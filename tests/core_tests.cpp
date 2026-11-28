#include "common/utf8.h"
#include "core/alias_rule.h"
#include "core/aux_table.h"
#include "core/bridge_session.h"
#include "core/code_table.h"
#include "core/pipeline.h"
#include "core/raw_buffer.h"
#include "core/reset_ring.h"
#include "core/scheme.h"
#include "core/shuangpin.h"
#include "target/patch_verify.h"

#include <cassert>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

using namespace doubao_table::core;
using namespace doubao_table::common;

int g_passed = 0;

void Expect(bool cond, const char* expr, int line) {
    if (!cond) {
        std::cerr << "FAIL at line " << line << ": " << expr << "\n";
        std::exit(1);
    }
    ++g_passed;
}

#define EXPECT(expr) Expect((expr), #expr, __LINE__)

void TestUtf8Helpers() {
    EXPECT(Utf8CharLength("") == 0);
    EXPECT(Utf8CharLength("abc") == 3);
    EXPECT(Utf8CharLength("你好") == 2);
    EXPECT(Utf8CharLength("A站") == 2);
    EXPECT(Utf8CharLength("①") == 1);

    const auto cps = DecodeUtf8Codepoints("试试");
    EXPECT(cps.size() == 2);
    EXPECT(cps[0] == cps[1]);
}

void TestAliasEngine() {
    const Scheme jde = DefaultJdeScheme();
    AliasEngine alias(jde);

    EXPECT(alias.MapPairSecond('x', 'o') == 'q');
    EXPECT(alias.MapPairSecond('q', 'o') == 'x');
    EXPECT(alias.MapPairSecond('c', 'l') == 's');
    EXPECT(alias.MapPairSecond('z', 'l') == 's');
    EXPECT(alias.MapPairSecond('a', 'b') == 'b');

    // Length < 4: unchanged
    EXPECT(alias.MapFullCode("xo") == "xo");
    EXPECT(alias.MapFullCode("cl") == "cl");
    // Length 4: pairs 0-1, 2-3
    EXPECT(alias.MapFullCode("bkxo") == "bkxq");
    EXPECT(alias.MapFullCode("cluh") == "csuh");
    // Length 5: pairs 0-1, 2-3; 5th char untouched
    EXPECT(alias.MapFullCode("bkxoo") == "bkxqo");
    EXPECT(alias.MapFullCode("abaxo") == "abaxo");
    // Length 6, 7, 8
    EXPECT(alias.MapFullCode("xozlcl") == "xqzs cs" || alias.MapFullCode("xozlcl") == "xqzscs");
    EXPECT(alias.MapFullCode("xozlcl") == "xqzscs");
    EXPECT(alias.MapFullCode("xozlcla") == "xqzscsa");
    EXPECT(alias.MapFullCode("xozlclqo") == "xqzscsqx");
    // Length > 8: unchanged
    EXPECT(alias.MapFullCode("xozlclqoa") == "xozlclqoa");

    // Variant expansion
    const auto variants = alias.ExpandVariants("xocl");
    EXPECT(variants.size() == 4);
    EXPECT(variants[0] == "xocl");
    EXPECT(variants[1] == "xqcl");
    EXPECT(variants[2] == "xocs");
    EXPECT(variants[3] == "xqcs");
}

void TestCodeTableAndAliasExcludesAbbreviated() {
    std::istringstream ss(
        "\xEF\xBB\xBF# comment\n"
        "bkxo\t原码词\t10\n"
        "bkxq\t冰袖\t100\n"
        "bkxq\t不可小觑\t200\n"  // 4-char abbreviation on 4-key code -> excluded on alias branch
        "cluh\t从商\t50\n"
        "cluh\t匆\t10\n"
        "csuh\t从上\t80\n"
        "uiui\t试试\t50\n"
        "uiui\t实时\t40\n"
        "ofyu\t①\t100\n"
        "ofyu\t成语\t10\n"
        "abcd\t①\t100\n"
        "abcd\t次选\t50\n"
        "ab\t啊吧\t100\n"
        "ab\t阿爸\t50\n"
        "ab\t阿宝\t20\n"
    );
    CodeTable table;
    EXPECT(table.LoadFromStream(ss));
    EXPECT(table.size() == 15);

    const Scheme jde = DefaultJdeScheme();
    AliasEngine alias(jde);

    // bkxo -> original branch gets "原码词", alias branch gets "冰袖" but NOT "不可小觑"
    const auto bkxo = table.Matches("bkxo", 9, alias, true);
    EXPECT(bkxo.size() == 2);
    EXPECT(bkxo[0] == "原码词");
    EXPECT(bkxo[1] == "冰袖");

    // Direct lookup of bkxq (not via alias) still includes 不可小觑 first
    const auto bkxq = table.Matches("bkxq", 9, alias, true);
    EXPECT(bkxq.size() == 2);
    EXPECT(bkxq[0] == "不可小觑");
    EXPECT(bkxq[1] == "冰袖");

    // cluh -> interleaves cluh (从商, 匆) and csuh (从上)
    const auto cluh = table.Matches("cluh", 9, alias, true);
    EXPECT(cluh.size() == 3);
    EXPECT(cluh[0] == "从商");
    EXPECT(cluh[1] == "从上");
    EXPECT(cluh[2] == "匆");
}

void TestPipelineRules() {
    std::istringstream table_ss(
        "cluh\t从商\t50\n"
        "cluh\t匆\t10\n"
        "csuh\t从上\t80\n"
        "uiui\t试试\t50\n"
        "uiui\t实时\t40\n"
        "ofyu\t①\t100\n"
        "ofyu\t成语\t10\n"
        "abcd\t①\t100\n"
        "abcd\t次选\t50\n"
        "ab\t①\t100\n"
        "ab\t次选\t50\n"
        "ab\t三选\t40\n"
        "ab\t四选\t30\n"
    );
    CodeTable table;
    EXPECT(table.LoadFromStream(table_ss));

    std::istringstream aux_ss(
        "char\taux\n"
        "试\tcg\n"
        "时\trc\n"
        "事\ta\n"
        "实\tb\n"
        "市\td\n"
    );
    AuxTable aux;
    EXPECT(aux.LoadFromStream(aux_ss));

    const Scheme jde = DefaultJdeScheme();
    CandidatePipeline pipeline(jde, table, &aux, nullptr);

    // 1. Placeholder rule on 4-code non-exempt with native candidate
    {
        PipelineRequest req;
        req.code = "abcd";
        req.native_count = 5;
        req.native_first_text = "原生首选";
        const auto plan = pipeline.Evaluate(req);
        EXPECT(plan.insert_index == 1);
        EXPECT(plan.placeholder_replaced);
        EXPECT(plan.items.size() == 1);
        EXPECT(plan.items[0].text == "次选");
    }

    // 2. Placeholder rule on 4-code non-exempt WITHOUT native candidate -> keep ①
    {
        PipelineRequest req;
        req.code = "abcd";
        req.native_count = 0;
        const auto plan = pipeline.Evaluate(req);
        EXPECT(plan.insert_index == 0);
        EXPECT(!plan.placeholder_replaced);
        EXPECT(plan.items.size() == 2);
        EXPECT(plan.items[0].text == "①");
    }

    // 3. Placeholder exempt code "ofyu" -> keep ① even with native candidate
    {
        PipelineRequest req;
        req.code = "ofyu";
        req.native_count = 5;
        req.native_first_text = "原生";
        const auto plan = pipeline.Evaluate(req);
        EXPECT(plan.insert_index == 0);
        EXPECT(!plan.placeholder_replaced);
        EXPECT(plan.items[0].text == "①");
    }

    // 4. Placeholder on 2-code (<4) -> keep ①, and short code limit = 3
    {
        PipelineRequest req;
        req.code = "ab";
        req.native_count = 5;
        req.native_first_text = "原生";
        const auto plan = pipeline.Evaluate(req);
        EXPECT(plan.insert_index == 0);
        EXPECT(!plan.placeholder_replaced);
        EXPECT(plan.items.size() == 3);
        EXPECT(plan.items[0].text == "①");
    }

    // 5. Single-char mode on 4-code: filter multi-char words, keep native #1 at slot 0
    {
        PipelineRequest req;
        req.code = "cluh";
        req.single_char_mode = true;
        req.native_count = 5;
        req.native_first_text = "从上";
        const auto plan = pipeline.Evaluate(req);
        EXPECT(plan.insert_index == 1);
        EXPECT(plan.items.size() == 1);
        EXPECT(plan.items[0].text == "匆");
    }

    // 6. 5-code aux filtering: filters both simple table and cached 4-code native pool
    {
        PipelineRequest req;
        req.code = "uiuic";
        req.native_count = 3;
        req.native_first_text = "实时";
        req.cached_native_words = {"实事", "时事", "市市"};
        const auto plan = pipeline.Evaluate(req);
        EXPECT(plan.aux_mode);
        EXPECT(plan.insert_index == 0);
        // "试试" (试->cg) and "实时" (时->rc) from code table + "时事" (时->rc) from native pool
        EXPECT(plan.items.size() == 3);
        EXPECT(plan.items[0].text == "试试");
        EXPECT(plan.items[1].text == "实时");
        EXPECT(plan.items[2].text == "时事");
    }
}

void TestShuangpinAbbreviatedSentenceBridge() {
    const Scheme jde = DefaultJdeScheme();
    AliasEngine alias(jde);

    // Complete double-pinyin sequences -> FullSyllables
    {
        const auto exp = ExpandForFullPinyin("uiui", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::FullSyllables);
        EXPECT(exp.letters == "shishi");
    }
    {
        const auto exp = ExpandForFullPinyin("bkxo", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::FullSyllables);
        EXPECT(exp.letters == "bingxiu");
    }
    {
        const auto exp = ExpandForFullPinyin("cluh", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::FullSyllables);
        EXPECT(exp.letters == "congshang");
    }
    {
        const auto exp = ExpandForFullPinyin("ksgeyihz", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::FullSyllables);
        EXPECT(exp.letters == "konggeyihou");
    }

    // 5-code aux query (uiui + c) -> stays FullSyllables so aux mode works
    {
        const auto exp = ExpandForFullPinyin("uiuic", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::FullSyllables);
        EXPECT(exp.letters == "shishic");
    }

    // R1 regression: sh/ch/zh are valid Xiaohe syllables (sang/cang/zang) and must
    // follow deterministic raw-shuangpin grammar instead of heuristic passthrough.
    {
        const auto exp = ExpandForFullPinyin("shui", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::FullSyllables);
        EXPECT(exp.letters == "sangshi");
    }
    {
        const auto exp = ExpandForFullPinyin("chui", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::FullSyllables);
        EXPECT(exp.letters == "cangshi");
    }
    {
        const auto exp = ExpandForFullPinyin("zhui", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::FullSyllables);
        EXPECT(exp.letters == "zangshi");
    }
    {
        const auto exp = ExpandForFullPinyin("shjq", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::FullSyllables);
        EXPECT(exp.letters == "sangjiu");
    }
    {
        // sh/ch/zh-prefixed 5-code aux queries
        const auto exp_s = ExpandForFullPinyin("shuic", alias, true, 4);
        EXPECT(exp_s.mode == ExpansionMode::FullSyllables);
        EXPECT(exp_s.letters == "sangshic");

        const auto exp_c = ExpandForFullPinyin("chuic", alias, true, 4);
        EXPECT(exp_c.mode == ExpansionMode::FullSyllables);
        EXPECT(exp_c.letters == "cangshic");

        const auto exp_z = ExpandForFullPinyin("zhuic", alias, true, 4);
        EXPECT(exp_z.mode == ExpansionMode::FullSyllables);
        EXPECT(exp_z.letters == "zangshic");
    }
    {
        // 3-key valid prefix "shi" (sh=sang + trailing initial i=ch) stays monotonic
        const auto exp = ExpandForFullPinyin("shi", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::FullSyllables);
        EXPECT(exp.letters == "sangch");
    }

    // Full-pinyin abbreviated sentences (简句)!
    {
        // "wjyglz" (我举一个例子): "yg" is not a valid Xiaohe pair -> InitialsSentence
        const auto exp = ExpandForFullPinyin("wjyglz", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::InitialsSentence);
        EXPECT(exp.letters == "wjyglz");
    }
    {
        // "vyuma" (这有什么啊): odd 5-key with invalid pair "um" -> zh'y'sh'm'a
        const auto exp = ExpandForFullPinyin("vyuma", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::InitialsSentence);
        EXPECT(exp.letters == "zhyshma");
    }
    {
        // "nvuzmla" (你这什么啦): odd 7-key -> n'zh'sh'z'm'l'a
        const auto exp = ExpandForFullPinyin("nvuzmla", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::InitialsSentence);
        EXPECT(exp.letters == "nzhshzmla");
    }
    {
        // "bzd" (不知道): invalid pair "bz" -> b'z'd
        const auto exp = ExpandForFullPinyin("bzd", alias, true, 4);
        EXPECT(exp.mode == ExpansionMode::InitialsSentence);
        EXPECT(exp.letters == "bzd");
    }
}

void TestBridgeSessionCalibration() {
    BridgeSession session;

    // 1. Fresh empty composition -> replay full target, never cancel/backspace
    {
        const auto d = PlanBridgeSync(session, 1, "", "sh", false);
        EXPECT(!d.cancel_existing);
        EXPECT(d.letters_to_send == "sh");
        EXPECT(d.needs_raw_display);
        CommitBridgeSync(session, 1, "u", "sh");
    }

    // 2. Monotonic append with Doubao display separator ('shi') -> append suffix only
    {
        const auto d = PlanBridgeSync(session, 1, "sh", "shi", false);
        EXPECT(!d.cancel_existing);
        EXPECT(d.letters_to_send == "i");
        CommitBridgeSync(session, 1, "ui", "shi");

        const auto d2 = PlanBridgeSync(session, 1, "shi'", "shish", false);
        EXPECT(!d2.cancel_existing);
        EXPECT(d2.letters_to_send == "sh");
        CommitBridgeSync(session, 1, "uiu", "shish");

        const auto d3 = PlanBridgeSync(session, 1, "shi'sh", "shishi", false);
        EXPECT(!d3.cancel_existing);
        EXPECT(d3.letters_to_send == "i");
        CommitBridgeSync(session, 1, "uiui", "shishi");
    }

    // 3. R2 safety invariant: mouse click committed composition externally (actual is empty),
    //    user then types the EXACT SAME code "uiui" again -> MUST replay full target, NOT skip!
    {
        const auto d = PlanBridgeSync(session, 1, "", "shishi", false);
        EXPECT(!d.cancel_existing);
        EXPECT(d.letters_to_send == "shishi");
        EXPECT(d.needs_raw_display);
    }

    // 4. R2 safety invariant: mouse click cancelled composition (actual is empty),
    //    user types DIFFERENT code -> MUST NOT cancel/backspace!
    {
        const auto d = PlanBridgeSync(session, 1, "", "wjyglz", false);
        EXPECT(!d.cancel_existing);
        EXPECT(d.letters_to_send == "wjyglz");
    }

    // 5. Divergence (e.g. double-pinyin prefix -> initials sentence or backspace) with active comp
    //    -> cancel real composition via Esc and replay full target
    {
        const auto d_bs = PlanBridgeSync(session, 1, "shi'shi", "shish", true);
        EXPECT(d_bs.cancel_existing);
        EXPECT(d_bs.letters_to_send == "shish");

        const auto d_div = PlanBridgeSync(session, 1, "shi'shi", "wjyglz", false);
        EXPECT(d_div.cancel_existing);
        EXPECT(d_div.letters_to_send == "wjyglz");
    }

    // 6. State drift (actual != session.sent) -> Esc cancel + full replay (never N backspaces)
    {
        const auto d = PlanBridgeSync(session, 1, "other", "shishi", false);
        EXPECT(d.cancel_existing);
        EXPECT(d.letters_to_send == "shishi");
    }

    // 7. Generation changed while actual comp is non-empty -> cancel and replay cleanly
    {
        const auto d = PlanBridgeSync(session, 2, "shi'shi", "shishi", false);
        EXPECT(d.cancel_existing);
        EXPECT(d.letters_to_send == "shishi");
    }

    // 8. Backspace empties target: cancel only if actual comp is non-empty
    {
        const auto d_active = PlanBridgeSync(session, 1, "sh", "", true);
        EXPECT(d_active.cancel_existing);
        EXPECT(d_active.letters_to_send.empty());
        EXPECT(!d_active.needs_raw_display);

        const auto d_empty = PlanBridgeSync(session, 1, "", "", true);
        EXPECT(!d_empty.cancel_existing);
        EXPECT(d_empty.letters_to_send.empty());
    }
}

void TestRawBufferAndBridgeEndToEnd() {
    const Scheme jde = DefaultJdeScheme();
    AliasEngine alias(jde);

    RawBufferManager raw_mgr;
    BridgeSession session;
    constexpr std::uint64_t kHwndA = 0x1001;
    constexpr std::uint64_t kHwndA2 = 0x1002;  // second window in SAME process A
    constexpr std::uint32_t kPidA = 4001;
    constexpr std::uint64_t kHwndB = 0x2002;
    constexpr std::uint32_t kPidB = 9999;

    raw_mgr.SetForeground(kHwndA, kPidA);

    // Type "uiui" into Window A
    for (char ch : std::string("uiui")) {
        raw_mgr.AppendLetter(ch);
    }
    EXPECT(raw_mgr.ActiveKeys() == "uiui");
    const auto exp_uiui = ExpandForFullPinyin(raw_mgr.ActiveKeys(), alias, true, 4);
    CommitBridgeSync(session, raw_mgr.Generation(), raw_mgr.ActiveKeys(), exp_uiui.letters);

    // 1. Background reset from DIFFERENT PID MUST NOT clear active Window A!
    const std::uint64_t gen_steady = raw_mgr.Generation();
    EXPECT(raw_mgr.ConsumeExternalReset(ExternalResetEvent{1, kPidB, kHwndB}) ==
           ResetOutcome::RecordedPending);
    EXPECT(raw_mgr.ActiveKeys() == "uiui");
    EXPECT(raw_mgr.Generation() == gen_steady);

    // 2. Same-PID, DIFFERENT-HWND background reset MUST NOT clear active Window A!
    EXPECT(raw_mgr.ConsumeExternalReset(ExternalResetEvent{2, kPidA, kHwndA2}) ==
           ResetOutcome::RecordedPending);
    EXPECT(raw_mgr.ActiveKeys() == "uiui");
    EXPECT(raw_mgr.Generation() == gen_steady);

    // 3. Mouse selection commits composition in Window A -> clears active & bumps generation
    EXPECT(raw_mgr.ConsumeExternalReset(ExternalResetEvent{3, kPidA, kHwndA}) ==
           ResetOutcome::ClearedActive);
    EXPECT(raw_mgr.ActiveKeys().empty());
    EXPECT(raw_mgr.Generation() > gen_steady);
    ResetBridgeSession(session);

    // Next key 'w' MUST start fresh ("w"), NEVER "uiuiw"!
    raw_mgr.AppendLetter('w');
    EXPECT(raw_mgr.ActiveKeys() == "w");
    const auto exp_w = ExpandForFullPinyin(raw_mgr.ActiveKeys(), alias, true, 4);
    const auto sync_w = PlanBridgeSync(session, raw_mgr.Generation(), "", exp_w.letters, false);
    EXPECT(!sync_w.cancel_existing);
    EXPECT(sync_w.letters_to_send == "w");
    CommitBridgeSync(session, raw_mgr.Generation(), raw_mgr.ActiveKeys(), exp_w.letters);

    // 4. Duplicate reset seq MUST be ignored without bumping generation
    const std::uint64_t gen_dup = raw_mgr.Generation();
    EXPECT(raw_mgr.ConsumeExternalReset(ExternalResetEvent{3, kPidA, kHwndA}) ==
           ResetOutcome::IgnoredDuplicate);
    EXPECT(raw_mgr.ActiveKeys() == "w");
    EXPECT(raw_mgr.Generation() == gen_dup);

    // 5. Mouse commit then retype the EXACT SAME code "uiui" step-by-step
    EXPECT(raw_mgr.ConsumeExternalReset(ExternalResetEvent{4, kPidA, kHwndA}) ==
           ResetOutcome::ClearedActive);
    EXPECT(raw_mgr.ActiveKeys().empty());

    const std::vector<std::string> expected_raws = {"u", "ui", "uiu", "uiui"};
    const std::vector<std::string> expected_sends = {"sh", "i", "sh", "i"};
    std::string simulated_doubao_comp;
    const std::string keys = "uiui";
    for (std::size_t i = 0; i < keys.size(); ++i) {
        raw_mgr.AppendLetter(keys[i]);
        EXPECT(raw_mgr.ActiveKeys() == expected_raws[i]);
        const auto exp = ExpandForFullPinyin(raw_mgr.ActiveKeys(), alias, true, 4);
        const auto d = PlanBridgeSync(session, raw_mgr.Generation(), simulated_doubao_comp,
                                      exp.letters, false);
        EXPECT(!d.cancel_existing);
        EXPECT(d.letters_to_send == expected_sends[i]);
        simulated_doubao_comp += d.letters_to_send;
        CommitBridgeSync(session, raw_mgr.Generation(), raw_mgr.ActiveKeys(), exp.letters);
    }
    EXPECT(simulated_doubao_comp == "shishi");

    // 6. Background slot reset MUST NOT be lost when switching back to B!
    //    Put "old" into Window B, switch to Window A, type "a", then Window B's reset arrives.
    raw_mgr.SetForeground(kHwndB, kPidB);
    for (char ch : std::string("old")) {
        raw_mgr.AppendLetter(ch);
    }
    EXPECT(raw_mgr.ActiveKeys() == "old");

    raw_mgr.SetForeground(kHwndA, kPidA);
    raw_mgr.ClearActive();
    raw_mgr.AppendLetter('a');
    EXPECT(raw_mgr.ActiveKeys() == "a");

    // B's external reset arrives while A is active:
    // - A MUST keep "a" untouched (ClearedBackground, NOT ClearedActive)
    // - Returning to B MUST find B cleared, so typing 'd' produces "d", NOT "oldd"!
    const std::uint64_t gen_a = raw_mgr.Generation();
    EXPECT(raw_mgr.ConsumeExternalReset(ExternalResetEvent{5, kPidB, kHwndB}) ==
           ResetOutcome::ClearedBackground);
    EXPECT(raw_mgr.ActiveKeys() == "a");
    EXPECT(raw_mgr.Generation() == gen_a);

    raw_mgr.SetForeground(kHwndB, kPidB);
    EXPECT(raw_mgr.ActiveKeys().empty());
    raw_mgr.AppendLetter('d');
    EXPECT(raw_mgr.ActiveKeys() == "d");

    // 7. Interleaved dual windows in SAME process A (kHwndA and kHwndA2):
    raw_mgr.SetForeground(kHwndA2, kPidA);
    raw_mgr.AppendLetter('x');
    raw_mgr.SetForeground(kHwndA, kPidA);
    EXPECT(raw_mgr.ActiveKeys() == "a");
    // Reset targeting kHwndA2 clears kHwndA2 in background without touching kHwndA ("a")
    EXPECT(raw_mgr.ConsumeExternalReset(ExternalResetEvent{6, kPidA, kHwndA2}) ==
           ResetOutcome::ClearedBackground);
    EXPECT(raw_mgr.ActiveKeys() == "a");
    raw_mgr.SetForeground(kHwndA2, kPidA);
    EXPECT(raw_mgr.ActiveKeys().empty());

    // 8. Same-HWND, same-PID document switch clears active raw
    raw_mgr.AppendLetter('z');
    EXPECT(raw_mgr.ConsumeExternalReset(ExternalResetEvent{7, kPidA, kHwndA2}) ==
           ResetOutcome::ClearedActive);
    EXPECT(raw_mgr.ActiveKeys().empty());

    // 9. Same HWND value reused by a DIFFERENT PID MUST NOT inherit old process's slot!
    raw_mgr.AppendLetter('q');
    EXPECT(raw_mgr.ActiveKeys() == "q");
    raw_mgr.SetForeground(kHwndA2, kPidB);
    EXPECT(raw_mgr.ActiveKeys().empty());
}

void TestMultiClientResetRing() {
    ResetRingBuffer ring;
    ring.Reset();
    RawBufferManager raw_mgr;

    constexpr std::uint32_t kPidA = 1001;
    constexpr std::uint64_t kHwndA = 0xA001;
    constexpr std::uint32_t kPidB = 2002;
    constexpr std::uint64_t kHwndB = 0xB002;
    constexpr std::uint32_t kPidC = 3003;
    constexpr std::uint64_t kHwndC = 0xC003;

    // Seed A with "oldA", B with "oldB", and leave C active with "keep"
    raw_mgr.SetForeground(kHwndA, kPidA);
    for (char ch : std::string("olda")) {
        raw_mgr.AppendLetter(ch);
    }
    raw_mgr.SetForeground(kHwndB, kPidB);
    for (char ch : std::string("oldb")) {
        raw_mgr.AppendLetter(ch);
    }
    raw_mgr.SetForeground(kHwndC, kPidC);
    for (char ch : std::string("keep")) {
        raw_mgr.AppendLetter(ch);
    }

    // 1. Two Clients (A then B) emit resets back-to-back BEFORE Loader drains!
    EXPECT(ring.Push(kPidA, kHwndA) == 1);
    EXPECT(ring.Push(kPidB, kHwndB) == 2);

    std::int32_t cursor = 0;
    const auto drained = ring.Drain(cursor);
    EXPECT(drained.size() == 2);
    EXPECT(cursor == 2);
    EXPECT(drained[0].seq == 1 && drained[0].pid == kPidA && drained[0].window_id == kHwndA);
    EXPECT(drained[1].seq == 2 && drained[1].pid == kPidB && drained[1].window_id == kHwndB);

    for (const auto& ev : drained) {
        EXPECT(raw_mgr.ConsumeExternalReset(ev) == ResetOutcome::ClearedBackground);
    }
    // Active window C MUST be untouched, while BOTH A and B MUST be cleared!
    EXPECT(raw_mgr.ActiveKeys() == "keep");
    raw_mgr.SetForeground(kHwndA, kPidA);
    EXPECT(raw_mgr.ActiveKeys().empty());
    raw_mgr.SetForeground(kHwndB, kPidB);
    EXPECT(raw_mgr.ActiveKeys().empty());

    // 2. Out-of-order multi-producer commit: ticket 4 commits before ticket 3 finishes!
    const std::int32_t t3 = ring.ReserveTicket();
    const std::int32_t t4 = ring.ReserveTicket();
    EXPECT(t3 == 3 && t4 == 4);
    ring.CommitTicket(t4, kPidB, kHwndB);
    // Drain pauses at uncommitted ticket 3 so ticket 3 is not skipped
    const auto partial = ring.Drain(cursor);
    EXPECT(partial.empty());
    EXPECT(cursor == 2);
    // Once ticket 3 commits, next drain receives BOTH 3 and 4 in order
    ring.CommitTicket(t3, kPidA, kHwndA);
    const auto ordered = ring.Drain(cursor);
    EXPECT(ordered.size() == 2);
    EXPECT(ordered[0].seq == 3 && ordered[0].pid == kPidA);
    EXPECT(ordered[1].seq == 4 && ordered[1].pid == kPidB);
    EXPECT(cursor == 4);

    // 3. Wraparound burst (> kCapacity pushes) drains the latest kCapacity events cleanly
    for (std::uint32_t i = 0; i < 40; ++i) {
        ring.Push(5000 + i, 0xF000 + i);
    }
    const auto burst = ring.Drain(cursor);
    EXPECT(burst.size() == ResetRingBuffer::kCapacity);
    EXPECT(burst.front().seq == 13);
    EXPECT(burst.back().seq == 44);
    EXPECT(cursor == 44);
}

void TestPagingCallPatchVerification() {
    using namespace doubao_table::target;

    const std::uintptr_t exe_base = 0x140000000ULL;
    const std::uintptr_t site = exe_base + 0x00f18ac0ULL;
    const std::uintptr_t orig_count = exe_base + 0x01053fc0ULL;

    // 1. Unpatched v1.0.0.23 call block -> MUST return false!
    {
        const unsigned char unpatched[8] = {0x48, 0x8b, 0xce, 0xe8, 0xf8, 0xb4, 0x13, 0x00};
        std::uintptr_t target = 0;
        EXPECT(!ValidatePagingCallBlockPatch(unpatched, site, 3, orig_count, target));
        EXPECT(target == orig_count);
    }

    // 2. Patched call block pointing to a relay page -> returns true + decoded relay addr
    {
        const std::uintptr_t relay = exe_base - 0x00100000ULL;
        const auto disp =
            static_cast<std::int32_t>(static_cast<std::intptr_t>(relay) -
                                      static_cast<std::intptr_t>(site + 8));
        unsigned char patched[8] = {0x48, 0x8b, 0xce, 0xe8, 0, 0, 0, 0};
        std::memcpy(patched + 4, &disp, sizeof(disp));
        std::uintptr_t target = 0;
        EXPECT(ValidatePagingCallBlockPatch(patched, site, 3, orig_count, target));
        EXPECT(target == relay);
    }

    // 3. Wrong opcode prefix -> returns false
    {
        const unsigned char bad[8] = {0x90, 0x90, 0x90, 0xe8, 0x00, 0x10, 0x00, 0x00};
        std::uintptr_t target = 0;
        EXPECT(!ValidatePagingCallBlockPatch(bad, site, 3, orig_count, target));
    }

    // 4. Relay prologue check
    {
        const unsigned char valid_relay[9] = {0x48, 0x8b, 0xd7, 0xff, 0x25, 0, 0, 0, 0};
        const unsigned char invalid_relay[9] = {0x48, 0x8b, 0x41, 0x10, 0x48, 0x2b, 0x41, 0x08, 0xc3};
        EXPECT(MatchesPagingRelayPrologue(valid_relay));
        EXPECT(!MatchesPagingRelayPrologue(invalid_relay));
    }

    // 5. Exact PE identity policy (only v1.1.1.12 and v1.0.0.23 are supported; unknown rejected)
    {
        EXPECT(MatchExactDoubaoPe(kImageMachineAmd64, kV11112Timestamp, kV11112ImageSize) ==
               ExactDoubaoVersion::V1_1_1_12);
        EXPECT(MatchExactDoubaoPe(kImageMachineAmd64, kV10023Timestamp, kV10023ImageSize) ==
               ExactDoubaoVersion::V1_0_0_23);
        // Unknown timestamp / size / architecture MUST be strictly rejected
        EXPECT(MatchExactDoubaoPe(kImageMachineAmd64, 0x12345678u, kV11112ImageSize) ==
               ExactDoubaoVersion::Unsupported);
        EXPECT(MatchExactDoubaoPe(kImageMachineAmd64, kV10023Timestamp, 0x02000000u) ==
               ExactDoubaoVersion::Unsupported);
        EXPECT(MatchExactDoubaoPe(0x014cu, kV11112Timestamp, kV11112ImageSize) ==
               ExactDoubaoVersion::Unsupported);
    }

    // 6. Health-check contract selection (defense-in-depth PID check & exact-version guard)
    {
        ResolvedProfileSnapshot file_exact{};
        file_exact.pid = 777;
        file_exact.strategy = 1;
        file_exact.count_call_offset = 3;
        file_exact.hook_site_rva = 0x00f18ac0;
        file_exact.candidate_count_rva = 0x01053fc0;

        ResolvedProfileSnapshot service_unverified{};
        service_unverified.verified = false;
        service_unverified.pid = 777;

        ResolvedProfileSnapshot selected{};
        // Unrecognized build -> rejected
        EXPECT(!SelectHealthCheckContract(777, service_unverified, false, file_exact, selected));

        // Exact known version -> allowed with exact RVAs
        EXPECT(SelectHealthCheckContract(777, service_unverified, true, file_exact, selected));
        EXPECT(selected.hook_site_rva == 0x00f18ac0);

        // Verified Service snapshot matching current PID is preferred
        ResolvedProfileSnapshot service_verified = file_exact;
        service_verified.verified = true;
        EXPECT(SelectHealthCheckContract(777, service_verified, true, file_exact, selected));
        EXPECT(selected.pid == 777);
        EXPECT(selected.verified);

        // Stale PID snapshot from an older ImeService instance -> MUST NOT be trusted!
        EXPECT(!SelectHealthCheckContract(888, service_verified, false, file_exact, selected));
    }
}

void TestSchemeOverrides() {
    Scheme s = DefaultJdeScheme();
    std::istringstream ini(
        "# Custom Wubi-like override\n"
        "preset = generic\n"
        "name = wubi86\n"
        "max_candidates = 5\n"
        "pair_aliases = ab->ac, de=df\n"
        "aux_enabled = false\n"
    );
    EXPECT(LoadSchemeOverrides(ini, s));
    EXPECT(s.name == "wubi86");
    EXPECT(s.max_candidates == 5);
    EXPECT(!s.aux_enabled);
    EXPECT(s.placeholder_token.empty());
    EXPECT(s.pair_aliases.size() == 2);
    EXPECT(s.pair_aliases[0].first == 'a' && s.pair_aliases[0].from == 'b' &&
           s.pair_aliases[0].to == 'c');
    EXPECT(s.pair_aliases[1].first == 'd' && s.pair_aliases[1].from == 'e' &&
           s.pair_aliases[1].to == 'f');
}

}  // namespace

int main() {
    TestUtf8Helpers();
    TestAliasEngine();
    TestCodeTableAndAliasExcludesAbbreviated();
    TestPipelineRules();
    TestShuangpinAbbreviatedSentenceBridge();
    TestBridgeSessionCalibration();
    TestRawBufferAndBridgeEndToEnd();
    TestMultiClientResetRing();
    TestPagingCallPatchVerification();
    TestSchemeOverrides();
    std::cout << "All core tests passed (" << g_passed << " assertions).\n";
    return 0;
}
