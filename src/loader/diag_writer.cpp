#include "loader/diag_writer.h"

#ifdef _WIN64
#include "common/win_util.h"

#include <windows.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <system_error>
#include <utility>

namespace doubao_table::loader {
namespace fs = std::filesystem;
namespace {

constexpr std::uint64_t kMiB = 1024 * 1024;
constexpr std::uint64_t kQuota = 128 * kMiB;
constexpr std::size_t kBatch = 256;

enum class TraceFlagState {
    Unknown,
    Absent,
    Present,
};

class Handle {
public:
    Handle() = default;
    explicit Handle(HANDLE handle) : handle_(handle) {}
    ~Handle() { reset(); }
    explicit operator bool() const { return handle_ && handle_ != INVALID_HANDLE_VALUE; }
    HANDLE get() const { return handle_; }
    void reset(HANDLE next = nullptr) {
        if (*this) {
            CloseHandle(handle_);
        }
        handle_ = next;
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;

private:
    HANDLE handle_ = nullptr;
};

class SessionDirectorySecurity {
public:
    SessionDirectorySecurity() {
        HANDLE raw_token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
            return;
        }
        Handle token(raw_token);
        alignas(void*) unsigned char user[256]{};
        DWORD returned = 0;
        if (!GetTokenInformation(token.get(), TokenUser, user, sizeof(user), &returned)) {
            return;
        }
        LPWSTR sid = nullptr;
        if (!ConvertSidToStringSidW(reinterpret_cast<const TOKEN_USER*>(user)->User.Sid, &sid)) {
            return;
        }
        const auto descriptor = std::wstring(L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;") + sid + L")";
        LocalFree(sid);
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.c_str(), SDDL_REVISION_1, &attributes_.lpSecurityDescriptor, nullptr);
    }

    ~SessionDirectorySecurity() { LocalFree(attributes_.lpSecurityDescriptor); }

    SECURITY_ATTRIBUTES* get() { return attributes_.lpSecurityDescriptor ? &attributes_ : nullptr; }

private:
    SECURITY_ATTRIBUTES attributes_{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
};

template <std::size_t Capacity>
class EventQueue {
public:
    bool Push(const core::DiagEvent& event) noexcept {
        const auto write = write_.load(std::memory_order_relaxed);
        if (write - read_.load(std::memory_order_acquire) == Capacity) {
            return false;
        }
        events_[write % Capacity] = event;
        write_.store(write + 1, std::memory_order_release);
        return true;
    }
    bool Empty() const noexcept {
        return read_.load(std::memory_order_relaxed) == write_.load(std::memory_order_acquire);
    }
    bool Pop(core::DiagEvent& event) noexcept {
        const auto read = read_.load(std::memory_order_relaxed);
        if (read == write_.load(std::memory_order_acquire)) {
            return false;
        }
        event = events_[read % Capacity];
        read_.store(read + 1, std::memory_order_release);
        return true;
    }

private:
    std::array<core::DiagEvent, Capacity> events_{};
    std::atomic<std::uint64_t> read_{0};
    std::atomic<std::uint64_t> write_{0};
};

enum class Entry {
    Missing,
    File,
    Directory,
    Other
};

Entry EntryType(const fs::path& path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ? Entry::Missing
                                                                              : Entry::Other;
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
        return Entry::Other;
    }
    return attrs & FILE_ATTRIBUTE_DIRECTORY ? Entry::Directory : Entry::File;
}

bool EnsureDirectory(const fs::path& path) {
    const auto entry = EntryType(path);
    return entry == Entry::Directory ||
           (entry == Entry::Missing &&
            (CreateDirectoryW(path.c_str(), nullptr) || EntryType(path) == Entry::Directory));
}

bool OwnedSession(const fs::path& path) {
    const auto name = path.filename().native();
    return name.size() >= 25 && name[8] == L'T' && name[21] == L'Z' && name[22] == L'-' &&
           name.find_first_not_of(L"0123456789TZ-") == std::wstring::npos;
}

bool OwnedSnapshot(const fs::path& path) {
    const auto name = path.filename().native();
    return name.compare(0, 9, L"snapshot-") == 0 &&
           name.find_first_not_of(L"0123456789TZ-.tmp", 9) == std::wstring::npos;
}

bool OwnedFile(const fs::path& path) {
    const auto name = path.filename().native();
    if (name == L"active.lock" || name == L"complete" || name == L"manifest.txt" ||
        name == L"timeline.log" || name == L"health.log") {
        return true;
    }
    for (const std::wstring_view prefix : {L"events", L"trace"}) {
        if (name.compare(0, prefix.size(), prefix) == 0 && name.size() >= prefix.size() + 4 &&
            name.compare(name.size() - 4, 4, L".log") == 0 &&
            name.substr(prefix.size(), name.size() - prefix.size() - 4)
                    .find_first_not_of(L".0123456789") == std::wstring::npos) {
            return true;
        }
    }
    return false;
}

template <class Visitor>
bool Visit(const fs::path& directory, Visitor&& visitor) {
    std::error_code error;
    for (fs::directory_iterator it(directory, error), end; !error && it != end;
         it.increment(error)) {
        if (!visitor(it->path())) {
            return false;
        }
    }
    return !error;
}

bool Measure(const fs::path& dir, std::uint64_t& bytes) {
    return Visit(dir, [&](const fs::path& path) {
        const auto kind = EntryType(path);
        if (kind == Entry::Directory) {
            return Measure(path, bytes);
        }
        if (kind == Entry::File && path.filename() != L"active.lock" &&
            path.filename() != L"quota.lock") {
            WIN32_FILE_ATTRIBUTE_DATA attrs{};
            if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attrs)) {
                return false;
            }
            if (!(attrs.dwFileAttributes &
                  (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) {
                bytes +=
                    (static_cast<std::uint64_t>(attrs.nFileSizeHigh) << 32) | attrs.nFileSizeLow;
            }
        }
        return true;
    });
}

bool DeleteOwned(const fs::path& path) {
    if (EntryType(path) != Entry::Directory) {
        return false;
    }
    if (!Visit(path, [](const fs::path& child) {
            const auto kind = EntryType(child);
            if (kind == Entry::Directory && OwnedSnapshot(child)) {
                return DeleteOwned(child);
            }
            return kind == Entry::File && OwnedFile(child) && DeleteFileW(child.c_str());
        })) {
        return false;
    }
    return RemoveDirectoryW(path.c_str()) != FALSE;
}

bool InactiveSession(const fs::path& dir) {
    const auto path = dir / L"active.lock";
    const auto kind = EntryType(path);
    if (kind != Entry::File) {
        return false;
    }
    Handle lease(CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                             FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    return static_cast<bool>(lease);
}

class Budget {
public:
    Budget(const fs::path& root, const fs::path& current) : root_(root), current_(current) {}

    bool Refresh() {
        bytes_ = pending_;
        return Measure(root_, bytes_);
    }

    void Commit(std::uint64_t written) { pending_ -= written; }

    bool Reserve(std::uint64_t wanted) {
        if (wanted > kQuota) {
            return false;
        }
        if (bytes_ <= kQuota - wanted) {
            bytes_ += wanted;
            pending_ += wanted;
            return true;
        }
        std::vector<fs::path> inactive;
        Visit(root_, [&](const fs::path& item) {
            if (OwnedSession(item) && EntryType(item) == Entry::Directory && item != current_ &&
                InactiveSession(item)) {
                inactive.push_back(item);
            }
            return true;
        });
        std::sort(inactive.begin(), inactive.end());
        for (const auto& dir : inactive) {
            Visit(dir, [](const fs::path& file) {
                if (EntryType(file) == Entry::File && OwnedFile(file) &&
                    file.filename().native().compare(0, 5, L"trace") == 0) {
                    DeleteFileW(file.c_str());
                }
                return true;
            });
            if (Refresh() && bytes_ <= kQuota - wanted) {
                bytes_ += wanted;
                pending_ += wanted;
                return true;
            }
        }
        for (const auto& dir : inactive) {
            DeleteOwned(dir);
            if (Refresh() && bytes_ <= kQuota - wanted) {
                bytes_ += wanted;
                pending_ += wanted;
                return true;
            }
        }
        return false;
    }

private:
    const fs::path& root_;
    const fs::path& current_;
    std::uint64_t bytes_ = 0;
    std::uint64_t pending_ = 0;
};

DWORD WriteAll(HANDLE file, std::string_view data) {
    DWORD written = 0;
    const auto size = static_cast<DWORD>(data.size());
    if (!WriteFile(file, data.data(), size, &written, nullptr)) {
        return GetLastError();
    }
    return written == size ? ERROR_SUCCESS : ERROR_WRITE_FAULT;
}

DWORD WriteNew(const fs::path& path, std::string_view data, bool flush) {
    Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!file) {
        return GetLastError();
    }
    const auto error = WriteAll(file.get(), data);
    if (error) {
        return error;
    }
    if (flush && !FlushFileBuffers(file.get())) {
        return GetLastError();
    }
    return ERROR_SUCCESS;
}

struct WriteOutcome {
    DWORD error = ERROR_SUCCESS;
    unsigned dropped = 0;

    void Fail(DWORD status, unsigned count) {
        error = status;
        dropped += count;
    }
};

class LogFile {
public:
    LogFile(const wchar_t* name, std::uint64_t limit) : name_(name), limit_(limit) {}

    WriteOutcome WriteBatch(const fs::path& session, const core::DiagEvent* begin,
                            const core::DiagEvent* end, const core::DiagClock& clock,
                            const core::DiagSessionPaths* paths, Budget& budget) {
        WriteOutcome outcome;
        std::string encoded;
        unsigned lines = 0;
        const auto flush = [&] {
            if (!lines) {
                return;
            }
            const auto error = Append(session, encoded);
            budget.Commit(encoded.size());
            if (error) {
                outcome.Fail(error, lines);
            }
            encoded.clear();
            lines = 0;
        };

        for (auto* event = begin; event != end; ++event) {
            const auto line = core::FormatDiagEvent(*event, clock, paths);
            if (size_ + encoded.size() + line.size() > limit_) {
                flush();
                if (const DWORD error = Rotate(session, budget)) {
                    outcome.Fail(error, 1);
                    continue;
                }
            }
            if (!budget.Reserve(line.size())) {
                outcome.Fail(ERROR_DISK_FULL, 1);
                continue;
            }
            encoded += line;
            ++lines;
        }
        flush();
        return outcome;
    }

    DWORD Finish() {
        if (!file_) {
            return ERROR_SUCCESS;
        }
        const auto error = FlushFileBuffers(file_.get()) ? ERROR_SUCCESS : GetLastError();
        file_.reset();
        return error;
    }

private:
    DWORD Rotate(const fs::path& session, Budget& budget) {
        if (segment_ >= 3) {
            const auto old = Path(session, segment_ - 3);
            const auto kind = EntryType(old);
            if (kind != Entry::Missing) {
                if (kind != Entry::File || !DeleteFileW(old.c_str())) {
                    return ERROR_ACCESS_DENIED;
                }
                if (!budget.Refresh()) {
                    return ERROR_READ_FAULT;
                }
            }
        }
        const DWORD error = Finish();
        ++segment_;
        size_ = 0;
        return error;
    }

    DWORD Append(const fs::path& session, std::string_view data) {
        if (!file_) {
            file_.reset(CreateFileW(Path(session, segment_).c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                                    nullptr, CREATE_NEW,
                                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (!file_) {
                return GetLastError();
            }
        }
        size_ += data.size();  // Reserve bytes even if the device reports a short write.
        return WriteAll(file_.get(), data);
    }

    fs::path Path(const fs::path& session, unsigned segment) const {
        auto name = name_;
        if (segment) {
            name += L"." + std::to_wstring(segment);
        }
        return session / (name + L".log");
    }

    std::wstring name_;
    std::uint64_t limit_;
    Handle file_;
    std::uint64_t size_ = 0;
    unsigned segment_ = 0;
};

}  // namespace

struct DiagWriter::State {
    State(std::wstring app, std::uint64_t id, core::DiagClock times)
        : app_dir(std::move(app)),
          session(id),
          clock(times),
          wake(CreateEventW(nullptr, FALSE, FALSE, nullptr)),
          done(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
    ~State() {
        delete snapshot.load(std::memory_order_relaxed);
        delete final_snapshot.load(std::memory_order_relaxed);
    }

    void CheckFlag() {
        const DWORD attrs = GetFileAttributesW((app_dir / L"diag.flag").c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES) {
            const auto state = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 ? TraceFlagState::Absent
                                                                       : TraceFlagState::Present;
            flag.store(state, std::memory_order_relaxed);
            flag_error.store(0, std::memory_order_relaxed);
            return;
        }
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            flag.store(TraceFlagState::Absent, std::memory_order_relaxed);
            flag_error.store(0, std::memory_order_relaxed);
        } else {
            flag_error.store(error, std::memory_order_relaxed);
        }
    }

    bool OpenDirectory() {
        const auto utc = core::FormatDiagUtc(clock.unix_origin_us, true);
        const auto name = std::wstring(utc.begin(), utc.end()) + L"-" + std::to_wstring(session);
        const auto local = common::ReadEnvVar(L"LOCALAPPDATA");
        if (!local.empty()) {
            const fs::path parent = fs::path(local) / L"DoubaoTableHook";
            if (EnsureDirectory(parent)) {
                if (TryDirectory(parent / L"Logs", name)) {
                    return true;
                }
                if (GetLastError() == ERROR_SHARING_VIOLATION) {
                    return false;
                }
            }
        }
        return TryDirectory(app_dir / L"Logs", name);
    }

    bool TryDirectory(const fs::path& candidate, const std::wstring& name) {
        if (!EnsureDirectory(candidate)) {
            return false;
        }
        Handle lock(CreateFileW((candidate / L"quota.lock").c_str(), GENERIC_WRITE, 0, nullptr,
                                OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!lock) {
            return false;
        }
        const auto dir = candidate / name;
        SessionDirectorySecurity security;
        if (!security.get()) {
            return false;
        }
        if (!CreateDirectoryW(dir.c_str(), security.get())) {
            return false;
        }
        active.reset(CreateFileW((dir / L"active.lock").c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                                 nullptr, CREATE_NEW,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!active) {
            return false;
        }
        root = candidate;
        current = dir;
        const auto value = std::make_shared<const std::wstring>(dir.native());
        std::atomic_store_explicit(&directory, value, std::memory_order_release);
        return true;
    }

    DWORD WriteSnapshot(const DiagSnapshot& data, Budget& budget) {
        std::string timeline;
        timeline.reserve(data.timeline.size() * 320);
        for (const auto& event : data.timeline) {
            timeline += core::FormatDiagEvent(event, clock, &data.manifest.paths);
        }
        const auto manifest = core::FormatDiagManifest(data.manifest);
        const auto bytes = timeline.size() + manifest.size() + data.health.size();
        if (!budget.Reserve(bytes)) {
            return ERROR_DISK_FULL;
        }
        const auto now = std::chrono::duration_cast<std::chrono::microseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
        const auto utc = core::FormatDiagUtc(now, true);
        const auto name = L"snapshot-" + std::wstring(utc.begin(), utc.end()) + L"-" +
                          std::to_wstring(++snapshot_number);
        const auto tmp = current / (name + L".tmp");
        if (!CreateDirectoryW(tmp.c_str(), nullptr)) {
            budget.Commit(bytes);
            return GetLastError();
        }
        DWORD error = WriteNew(tmp / L"manifest.txt", manifest, true);
        if (!error) {
            error = WriteNew(tmp / L"timeline.log", timeline, true);
        }
        if (!error) {
            error = WriteNew(tmp / L"health.log", data.health, true);
        }
        if (!error) {
            error = WriteNew(tmp / L"complete", {}, true);
        }
        if (!error && !MoveFileExW(tmp.c_str(), (current / name).c_str(), MOVEFILE_WRITE_THROUGH)) {
            error = GetLastError();
        }
        if (error) {
            DeleteOwned(tmp);
        }
        budget.Commit(bytes);
        return error;
    }

    bool Drain(bool final) {
        if (events.Empty() && trace.Empty() && !snapshot.load(std::memory_order_acquire) &&
            !(final && final_snapshot.load(std::memory_order_acquire))) {
            return false;
        }
        if (current.empty() || EntryType(root) != Entry::Directory ||
            EntryType(current) != Entry::Directory) {
            return false;
        }

        Handle lock;
        for (unsigned attempt = 0; attempt < (final ? 8u : 1u); ++attempt) {
            lock.reset(CreateFileW((root / L"quota.lock").c_str(), GENERIC_WRITE, 0, nullptr,
                                   OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (lock) {
                break;
            }
            const auto error = GetLastError();
            last_error.store(error, std::memory_order_relaxed);
            if (!final || error != ERROR_SHARING_VIOLATION) {
                return false;
            }
            Sleep(10);
        }
        if (!lock) {
            return false;
        }
        Budget budget(root, current);
        if (!budget.Refresh()) {
            last_error.store(ERROR_READ_FAULT, std::memory_order_relaxed);
            return false;
        }

        std::array<core::DiagEvent, kBatch> batch;
        std::size_t count = 0;
        while (count < batch.size() && events.Pop(batch[count])) {
            ++count;
        }
        const std::size_t regular = count;
        while (count < batch.size() && trace.Pop(batch[count])) {
            ++count;
        }
        const auto paths = std::atomic_load_explicit(&session_paths, std::memory_order_acquire);
        const auto durable = events_file.WriteBatch(current, batch.data(), batch.data() + regular,
                                                    clock, paths.get(), budget);
        std::unique_ptr<DiagSnapshot> pending(
            snapshot.exchange(nullptr, std::memory_order_acq_rel));
        if (!pending && final) {
            pending.reset(final_snapshot.exchange(nullptr, std::memory_order_acq_rel));
        }
        const DWORD snapshot_error = pending ? WriteSnapshot(*pending, budget) : ERROR_SUCCESS;
        const auto detail = trace_file.WriteBatch(current, batch.data() + regular,
                                                  batch.data() + count, clock, paths.get(), budget);
        const auto error =
            durable.error ? durable.error : (snapshot_error ? snapshot_error : detail.error);
        if (error) {
            drops.fetch_add(durable.dropped + detail.dropped + (snapshot_error ? 1 : 0),
                            std::memory_order_relaxed);
            last_error.store(error, std::memory_order_relaxed);
        }
        return count || pending;
    }

    void Run() noexcept {
        try {
            if (!OpenDirectory()) {
                last_error.store(GetLastError(), std::memory_order_relaxed);
            }
            ULONGLONG next_flag = 0;
            ULONGLONG next_open = GetTickCount64() + 5000;
            while (!stop.load(std::memory_order_acquire)) {
                WaitForSingleObject(wake.get(), 100);
                const auto now = GetTickCount64();
                if (now >= next_flag) {
                    CheckFlag();
                    next_flag = now + 1000;
                }
                if (current.empty() && now >= next_open) {
                    if (!OpenDirectory()) {
                        last_error.store(GetLastError(), std::memory_order_relaxed);
                    }
                    next_open = now + 5000;
                }
                for (unsigned pass = 0; pass < 8 && Drain(false); ++pass) {
                }
            }
            while (Drain(true)) {
            }
            const auto event_error = events_file.Finish();
            const auto trace_error = trace_file.Finish();
            if (event_error || trace_error) {
                last_error.store(event_error ? event_error : trace_error,
                                 std::memory_order_relaxed);
            }
            active.reset();
        } catch (...) {
            last_error.store(ERROR_GEN_FAILURE, std::memory_order_relaxed);
        }
        SetEvent(done.get());
    }

    fs::path app_dir;
    std::uint64_t session;
    core::DiagClock clock;
    Handle wake;
    Handle done;
    Handle active;
    fs::path current;
    fs::path root;
    std::shared_ptr<const std::wstring> directory;
    std::shared_ptr<const core::DiagSessionPaths> session_paths;
    EventQueue<1024> events;
    EventQueue<2048> trace;
    LogFile events_file{L"events", 4 * kMiB};
    LogFile trace_file{L"trace", 8 * kMiB};
    std::atomic<DiagSnapshot*> snapshot{nullptr};
    std::atomic<DiagSnapshot*> final_snapshot{nullptr};
    std::atomic<std::uint64_t> drops{0};
    std::atomic<bool> stop{false};
    std::atomic<DWORD> last_error{0};
    std::atomic<DWORD> flag_error{0};
    std::atomic<TraceFlagState> flag{TraceFlagState::Unknown};
    unsigned snapshot_number = 0;
};

DiagWriter::~DiagWriter() { Stop(); }

bool DiagWriter::Start(const std::wstring& app_dir, std::uint64_t session, core::DiagClock clock) {
    try {
        state_ = std::make_shared<State>(app_dir, session, clock);
        if (!state_->wake || !state_->done) {
            state_->last_error.store(GetLastError(), std::memory_order_relaxed);
            return false;
        }
        thread_ = std::thread([state = state_] { state->Run(); });
        return true;
    } catch (...) {
        if (state_) {
            state_->last_error.store(ERROR_NOT_ENOUGH_MEMORY, std::memory_order_relaxed);
        }
        return false;
    }
}

bool DiagWriter::Stop() {
    if (!thread_.joinable()) {
        return true;
    }
    state_->stop.store(true, std::memory_order_release);
    SetEvent(state_->wake.get());
    const DWORD wait = WaitForSingleObject(state_->done.get(), 2000);
    if (wait == WAIT_OBJECT_0) {
        thread_.join();
        return true;
    }
    // The writer owns a reference to all of its state and all file handles.
    // Its pending I/O cannot hold the Collector or the UI during process exit.
    thread_.detach();
    return false;
}

void DiagWriter::Offer(const core::DiagEvent& event) noexcept {
    if (!state_) {
        return;
    }
    if (event.flags & core::kDiagFlagTraceEnabled) {
        if (!state_->trace.Push(event)) {
            state_->drops.fetch_add(1, std::memory_order_relaxed);
        }
    }
    if (event.level != core::DiagLevel::Trace && !(event.flags & core::kDiagFlagFlightOnly)) {
        if (!state_->events.Push(event)) {
            state_->drops.fetch_add(1, std::memory_order_relaxed);
        }
    }
}

bool DiagWriter::OfferSnapshot(std::unique_ptr<DiagSnapshot>& pending) noexcept {
    if (!state_ || !pending) {
        return false;
    }
    auto* raw = pending.release();
    auto* empty = static_cast<DiagSnapshot*>(nullptr);
    if (!state_->snapshot.compare_exchange_strong(empty, raw)) {
        pending.reset(raw);
        return false;
    }
    if (state_->wake) {
        SetEvent(state_->wake.get());
    }
    return true;
}

void DiagWriter::OfferFinalSnapshot(std::unique_ptr<DiagSnapshot> pending) noexcept {
    if (state_ && pending) {
        delete state_->final_snapshot.exchange(pending.release(), std::memory_order_acq_rel);
    }
}

std::uint64_t DiagWriter::Drops() const noexcept {
    return state_ ? state_->drops.load(std::memory_order_relaxed) : 0;
}
std::uint32_t DiagWriter::LastError() const noexcept {
    return state_ ? state_->last_error.load(std::memory_order_relaxed) : ERROR_NOT_READY;
}
bool DiagWriter::TraceFlagPresent() const noexcept {
    return state_ && state_->flag.load(std::memory_order_relaxed) == TraceFlagState::Present;
}
std::uint32_t DiagWriter::FlagError() const noexcept {
    return state_ ? state_->flag_error.load(std::memory_order_relaxed) : 0;
}
std::wstring DiagWriter::Directory() const {
    if (!state_) {
        return {};
    }
    const auto path = std::atomic_load_explicit(&state_->directory, std::memory_order_acquire);
    return path ? *path : std::wstring();
}

void DiagWriter::SetSessionPaths(std::shared_ptr<const core::DiagSessionPaths> paths) {
    if (state_) {
        std::atomic_store_explicit(&state_->session_paths, std::move(paths),
                                   std::memory_order_release);
    }
}

std::shared_ptr<const core::DiagSessionPaths> DiagWriter::SessionPaths() const {
    return state_ ? std::atomic_load_explicit(&state_->session_paths, std::memory_order_acquire)
                  : nullptr;
}

}  // namespace doubao_table::loader
#endif
