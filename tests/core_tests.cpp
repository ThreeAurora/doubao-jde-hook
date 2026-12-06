#include "common/utf8.h"
#include "core/alias_rule.h"
#include "core/aux_table.h"
#include "core/bridge_session.h"
#include "core/code_table.h"
#include "core/composition_state.h"
#include "core/diag_event.h"
#include "core/diag_format.h"
#include "core/diag_health.h"
#include "core/diag_ring.h"
#include "core/key_state.h"
#include "core/pipeline.h"
#include "core/raw_buffer.h"
#include "core/reset_queue.h"
#include "core/scheme.h"
#include "core/shuangpin.h"
#include "target/patch_verify.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <memory>
#include <cassert>
#include <iostream>
#include <iterator>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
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

    // Length 2: syllable-level pairs are remapped too (alias_min_len == 2)
    EXPECT(alias.MapFullCode("xo") == "xq");
    EXPECT(alias.MapFullCode("cl") == "cs");
    EXPECT(alias.MapFullCode("qo") == "qx");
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

    std::istringstream short_codes(
        "a\t首\t1\n"
        "aa\t重\t3\n"
        "ab\t三\t7\n"
        "ad\t四\t5\n"
        "ae\t重\t99\n"
        "af\t序\t7\n");
    EXPECT(table.LoadFromStream(short_codes));
    const std::vector<std::string> top3{"首", "重", "三"};
    EXPECT(table.Lookup("a", 3) == top3);
    const std::vector<std::string> filtered_top3{"重", "三", "序"};
    EXPECT(table.Lookup("a", 3, true) == filtered_top3);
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
        EXPECT(d.reason == BridgeSyncReason::EmptyActual);
        EXPECT(!d.cancel_existing);
        EXPECT(d.letters_to_send == "sh");
        EXPECT(d.needs_raw_display);
        CommitBridgeSync(session, 1, "u", "sh");
    }

    // 2. Monotonic append with Doubao display separator ('shi') -> append suffix only
    {
        const auto d = PlanBridgeSync(session, 1, "sh", "shi", false);
        EXPECT(d.reason == BridgeSyncReason::Delta);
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
        EXPECT(d.reason == BridgeSyncReason::Drift);
        EXPECT(d.cancel_existing);
        EXPECT(d.letters_to_send == "shishi");
    }

    // 7. Generation changed while actual comp is non-empty -> cancel and replay cleanly
    {
        const auto d = PlanBridgeSync(session, 2, "shi'shi", "shishi", false);
        EXPECT(d.reason == BridgeSyncReason::GenerationChanged);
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

// 场景闸门（全屏游戏）会整段丢弃按键，CapsLock 的内部记账会和系统真实状态错位。
// 错位后每个字母都被当成大写压制、永不产生组码，表现为"挂接掉了"。以系统状态为准自愈。
void TestCapsLockResync() {
    RawBufferManager raw;
    RawKeyState keys;
    raw.SetForeground(31, 301);

    EXPECT(!keys.SyncCapsLock(false));
    EXPECT(keys.Apply(raw, {RawKey::CapsLock, true}, true, false).effect == RawKeyEffect::None);
    EXPECT(keys.CapsLockOn());  // 正常情况下跟着按键翻转

    // 全屏里把大写关掉：内部还停在开，回来第一个键必须自动纠正。
    EXPECT(keys.SyncCapsLock(false));
    EXPECT(!keys.CapsLockOn());
    EXPECT(keys.Apply(raw, {RawKey::Letter, true, 'a'}, true, false).effect == RawKeyEffect::Appended);
    EXPECT(raw.ActiveKeys() == "a");

    // 反向错位：系统开着大写、内部记成关，纠正后字母必须被压制并清组码。
    EXPECT(keys.SyncCapsLock(true));
    EXPECT(keys.CapsLockOn());
    EXPECT(keys.Apply(raw, {RawKey::Letter, true, 'b'}, true, false).effect == RawKeyEffect::Changed);
    EXPECT(raw.ActiveKeys().empty());

    // 一致时不得报纠正，避免每次按键都写诊断。
    EXPECT(!keys.SyncCapsLock(true));
}

void TestRawKeyState() {
    const RawKeyEvent upper_a{RawKey::Letter, true, 'a', true};
    const RawKeyEvent lower_b{RawKey::Letter, true, 'b'};
    const RawKeyEvent shift_down{RawKey::Shift, true};
    const RawKeyEvent shift_up{RawKey::Shift, false};
    const RawKeyEvent caps_down{RawKey::CapsLock, true};
    const RawKeyEvent caps_up{RawKey::CapsLock, false};

    RawBufferManager raw;
    RawKeyState keys;
    raw.SetForeground(11, 101);

    const auto start = raw.Generation();
    EXPECT(keys.Apply(raw, shift_down, true, false).effect == RawKeyEffect::None);
    EXPECT(keys.Apply(raw, upper_a, true, false).effect == RawKeyEffect::None);
    EXPECT(keys.Apply(raw, shift_up, true, false).effect == RawKeyEffect::None);
    EXPECT(raw.ActiveKeys().empty());
    EXPECT(raw.Generation() == start);
    EXPECT(keys.Apply(raw, lower_b, true, false).effect == RawKeyEffect::Appended);
    EXPECT(raw.ActiveKeys() == "b");

    // A shifted letter alone still clears a nonempty raw, even without Shift down.
    EXPECT(keys.Apply(raw, upper_a, true, true).effect == RawKeyEffect::Changed);
    EXPECT(raw.ActiveKeys().empty());
    EXPECT(raw.Generation() > start);
    keys.Apply(raw, {RawKey::Letter, true, 'n'}, true, false);
    EXPECT(keys.Apply(raw, {RawKey::Letter, true, 'i'}, true, false).previous_letter == 'n');
    EXPECT(raw.ActiveKeys() == "ni");

    keys.Apply(raw, shift_down, true, true);
    EXPECT(raw.ActiveKeys() == "ni");  // Shift 不再注入 Esc / 不清组码
    keys.Apply(raw, upper_a, true, false);
    keys.Apply(raw, shift_up, true, false);
    EXPECT(keys.Apply(raw, lower_b, true, false).effect == RawKeyEffect::Appended);
    EXPECT(keys.Apply(raw, shift_down, true, false).effect == RawKeyEffect::None);  // 不清
    EXPECT(raw.ActiveKeys() == "b");

    // CapsLock autorepeat is one toggle; releasing and pressing again restores raw input.
    keys.Apply(raw, caps_down, true, false);
    keys.Apply(raw, caps_down, true, false);
    keys.Apply(raw, caps_up, true, false);
    EXPECT(keys.Apply(raw, lower_b, true, false).effect == RawKeyEffect::Changed);  // 大写态仍清组码
    EXPECT(raw.ActiveKeys().empty());
    keys.Apply(raw, caps_down, true, false);
    EXPECT(keys.Apply(raw, lower_b, true, false).effect == RawKeyEffect::Appended);
    EXPECT(keys.Apply(raw, caps_down, true, false).effect == RawKeyEffect::None);  // CapsLock 不再清组码
    EXPECT(raw.ActiveKeys() == "b");
    keys.Apply(raw, caps_up, true, false);
    EXPECT(keys.Apply(raw, caps_down, true, false).effect == RawKeyEffect::None);  // CapsLock 不再清组码
    EXPECT(raw.ActiveKeys() == "b");
    keys.Apply(raw, caps_up, true, false);
    keys.Apply(raw, caps_down, false, false);
    keys.Apply(raw, caps_up, false, false);
    EXPECT(keys.Apply(raw, lower_b, true, false).effect == RawKeyEffect::Appended);

    for (const auto separator : {RawKeyEvent{RawKey::Space, true},
                                 RawKeyEvent{RawKey::Enter, true},
                                 RawKeyEvent{RawKey::Digit, true},
                                 RawKeyEvent{RawKey::Escape, true},
                                 RawKeyEvent{RawKey::Backspace, true},
                                 RawKeyEvent{RawKey::Punctuation, false}}) {
        EXPECT(keys.Apply(raw, separator, true, false).effect == RawKeyEffect::Changed);
        EXPECT(keys.Apply(raw, upper_a, true, false).effect == RawKeyEffect::None);
        EXPECT(keys.Apply(raw, separator, true, false).effect == RawKeyEffect::None);
        EXPECT(keys.Apply(raw, lower_b, true, false).effect == RawKeyEffect::Appended);
        EXPECT(raw.ActiveKeys() == "b");
    }

    keys.Apply(raw, upper_a, true, false);
    EXPECT(raw.SetForeground(22, 102));
    keys.ResetSelection();
    EXPECT(keys.Apply(raw, lower_b, true, false).effect == RawKeyEffect::Appended);
    EXPECT(raw.SetForeground(11, 101));
    keys.ResetSelection();
    EXPECT(raw.ActiveKeys().empty());
    EXPECT(keys.Apply(raw, upper_a, true, false).effect == RawKeyEffect::None);
    EXPECT(raw.ConsumeExternalReset({1, 101, 11, raw.Generation()}) == ResetOutcome::ClearedActive);
    keys.ResetSelection();
    EXPECT(keys.Apply(raw, lower_b, true, false).effect == RawKeyEffect::Appended);

    keys.Apply(raw, upper_a, true, false);
    EXPECT(keys.Apply(raw, lower_b, false, false).effect == RawKeyEffect::None);
    EXPECT(keys.Apply(raw, lower_b, true, false).effect == RawKeyEffect::Appended);
    EXPECT(keys.Apply(raw, lower_b, false, false).effect == RawKeyEffect::Changed);
    EXPECT(keys.Apply(raw, {RawKey::Letter, true, 'b', false, true}, true, false).effect ==
           RawKeyEffect::None);
    EXPECT(keys.Apply(raw, lower_b, true, false).effect == RawKeyEffect::Appended);
    keys.SelectionPending();
    EXPECT(keys.Apply(raw, {RawKey::Letter, true, 'c'}, true, false).previous_letter == '\0');
    EXPECT(raw.ActiveKeys() == "c");
    EXPECT(keys.Apply(raw, {RawKey::Other, false}, true, false).effect == RawKeyEffect::None);
    EXPECT(raw.ActiveKeys() == "c");
}

void TestCompositionResetGenerations() {
    using Probe = CompositionProbeState;
    EXPECT(MergeCompositionProbes(Probe::Unknown, Probe::Unknown) == Probe::Unknown);
    EXPECT(MergeCompositionProbes(Probe::Inactive, Probe::Unknown) == Probe::Inactive);
    EXPECT(MergeCompositionProbes(Probe::Unknown, Probe::Inactive) == Probe::Inactive);
    EXPECT(MergeCompositionProbes(Probe::Inactive, Probe::Inactive) == Probe::Inactive);
    EXPECT(MergeCompositionProbes(Probe::Inactive, Probe::Active) == Probe::Active);
    EXPECT(MergeCompositionProbes(Probe::Active, Probe::Inactive) == Probe::Active);
    EXPECT(MergeCompositionProbes(Probe::Active, Probe::Unknown) == Probe::Active);
    EXPECT(MergeCompositionProbes(Probe::Unknown, Probe::Active) == Probe::Active);

    constexpr std::uint32_t kPid = 101;
    constexpr std::uint32_t kTidA = 201, kTidB = 202;
    constexpr std::uint64_t kWindowA = 11, kWindowB = 22;
    RawBufferManager raw;
    CompositionTracker thread_a, thread_b;
    ResetQueueData queue{};
    ResetQueueInit(queue);
    std::int32_t cursor = 0;

    raw.SetForeground(kWindowA, kPid);
    raw.AppendLetter('a');
    const auto first = raw.Generation();
    EXPECT(thread_a.Observe(Probe::Active, {kPid, kTidA, kWindowA, first, true}).pid == 0);
    EXPECT(thread_b.Observe(Probe::Inactive, {}).pid == 0);
    EXPECT(thread_a.Observe(Probe::Unknown, {}).pid == 0);
    EXPECT(raw.ClearActive());
    const auto second = raw.Generation();
    EXPECT(second > first);
    // A pre-dispatch sample can still see the old native composition after
    // the Loader has handled a commit and published an empty raw.
    thread_a.Observe(Probe::Active, {kPid, kTidA, kWindowA, second, false});
    raw.AppendLetter('b');
    const auto ended = thread_a.Observe(Probe::Inactive, {});
    EXPECT(ended.pid == kPid && ended.tid == kTidA && ended.window_id == kWindowA);
    EXPECT(ended.generation == first);
    EXPECT(thread_a.Observe(Probe::Inactive, {}).pid == 0);
    ResetQueuePush(queue, ended.pid, ended.window_id, ended.generation);
    const auto delayed = ResetQueueDrain(queue, cursor);
    EXPECT(delayed.size() == 1 && delayed.front().generation == first);
    EXPECT(raw.ConsumeExternalReset(delayed.front()) == ResetOutcome::IgnoredStaleGeneration);
    EXPECT(raw.ActiveKeys() == "b" && raw.Generation() == second);
    EXPECT(raw.ConsumeExternalReset(delayed.front()) == ResetOutcome::IgnoredDuplicate);

    thread_a.Observe(Probe::Active, {kPid, kTidA, kWindowA, second, true});
    const auto ended_second = thread_a.Observe(Probe::Inactive, {});
    ResetQueuePush(queue, ended_second.pid, ended_second.window_id, ended_second.generation);
    ResetQueuePush(queue, kPid, kWindowA, first);   // Later producer with older generation.
    ResetQueuePush(queue, kPid, kWindowA, 0);       // Legacy producer cannot lower it either.
    const auto coalesced = ResetQueueDrain(queue, cursor);
    EXPECT(coalesced.size() == 1 && coalesced.front().generation == second);
    EXPECT(raw.ConsumeExternalReset(coalesced.front()) == ResetOutcome::ClearedActive);
    EXPECT(raw.ActiveKeys().empty());

    raw.AppendLetter('c');
    const auto gen_a = raw.Generation();
    thread_a.Observe(Probe::Active, {kPid, kTidA, kWindowA, gen_a, true});
    raw.SetForeground(kWindowB, kPid);
    raw.AppendLetter('d');
    const auto gen_b = raw.Generation();
    thread_b.Observe(Probe::Active, {kPid, kTidB, kWindowB, gen_b, true});
    const auto ended_a = thread_a.Observe(Probe::Inactive, {});
    EXPECT(ended_a.window_id == kWindowA && ended_a.generation == gen_a && gen_a < gen_b);
    const auto old_background = ResetQueuePush(queue, kPid, kWindowA, first);
    const auto new_background = ResetQueuePush(queue, ended_a.pid, ended_a.window_id,
                                               ended_a.generation);
    EXPECT(new_background > old_background);
    const auto bg = ResetQueueDrain(queue, cursor);
    EXPECT(bg.size() == 1 && bg.front().generation == gen_a);
    EXPECT(raw.ConsumeExternalReset({bg.front().seq - 1, kPid, kWindowA, first}) ==
           ResetOutcome::IgnoredStaleGeneration);
    EXPECT(raw.ConsumeExternalReset(bg.front()) == ResetOutcome::ClearedBackground);
    EXPECT(raw.ActiveKeys() == "d" && raw.Generation() == gen_b);
    EXPECT(thread_b.Observe(Probe::Inactive, {}).generation == gen_b);
    raw.SetForeground(kWindowA, kPid);
    EXPECT(raw.ActiveKeys().empty());

    raw.SetForeground(kWindowB, kPid);
    EXPECT(raw.Generation() > gen_b && raw.ActiveKeys() == "d");
    EXPECT(raw.ConsumeExternalReset({cursor + 1, kPid, kWindowB, gen_b}) ==
           ResetOutcome::IgnoredStaleGeneration);
    EXPECT(raw.ActiveKeys() == "d");
    EXPECT(raw.Backspace());
    raw.AppendLetter('e');
    EXPECT(raw.ConsumeExternalReset({cursor + 2, kPid, kWindowB, gen_b}) ==
           ResetOutcome::IgnoredStaleGeneration);
    EXPECT(raw.ActiveKeys() == "e");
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

void TestMultiClientResetQueue() {
    ResetQueueData queue{};
    ResetQueueInit(queue);
    RawBufferManager raw_mgr;

    constexpr std::uint32_t kPidA = 1001;
    constexpr std::uint64_t kHwndA = 0xA001;
    constexpr std::uint32_t kPidB = 2002;
    constexpr std::uint64_t kHwndB = 0xB002;
    constexpr std::uint32_t kPidC = 3003;
    constexpr std::uint64_t kHwndC = 0xC003;

    // Seed A with "olda", B with "oldb", and leave C active with "keep"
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

    // 1. Two Clients (A then B) push before Loader drains -> BOTH preserved, C untouched
    EXPECT(ResetQueuePush(queue, kPidA, kHwndA) == 1);
    EXPECT(ResetQueuePush(queue, kPidB, kHwndB) == 2);

    std::int32_t cursor = 0;
    const auto drained = ResetQueueDrain(queue, cursor);
    EXPECT(drained.size() == 2);
    EXPECT(cursor == 2);
    EXPECT(drained[0].seq == 1 && drained[0].pid == kPidA && drained[0].window_id == kHwndA);
    EXPECT(drained[1].seq == 2 && drained[1].pid == kPidB && drained[1].window_id == kHwndB);
    EXPECT(queue.count == 0);

    for (const auto& ev : drained) {
        EXPECT(raw_mgr.ConsumeExternalReset(ev) == ResetOutcome::ClearedBackground);
    }
    EXPECT(raw_mgr.ActiveKeys() == "keep");
    raw_mgr.SetForeground(kHwndA, kPidA);
    EXPECT(raw_mgr.ActiveKeys().empty());
    raw_mgr.SetForeground(kHwndB, kPidB);
    EXPECT(raw_mgr.ActiveKeys().empty());

    // 2. Repeated target coalescing: 50 resets for A + 1 reset for B -> 2 coalesced entries,
    //    B is NOT evicted by noisy A, and drained seqs remain strictly monotonic!
    EXPECT(ResetQueuePush(queue, kPidB, kHwndB) == 3);
    for (int i = 0; i < 50; ++i) {
        ResetQueuePush(queue, kPidA, kHwndA);
    }
    EXPECT(queue.count == 2);
    const auto coalesced = ResetQueueDrain(queue, cursor);
    EXPECT(coalesced.size() == 2);
    EXPECT(coalesced[0].pid == kPidB && coalesced[0].seq == 3);
    EXPECT(coalesced[1].pid == kPidA && coalesced[1].seq == 53);
    EXPECT(cursor == 53);

    // 3. Consecutive empty drain does not mis-advance cursor
    const auto empty_drain = ResetQueueDrain(queue, cursor);
    EXPECT(empty_drain.empty());
    EXPECT(cursor == 53);

    // 4. Explicit FIFO overflow policy: pushing 80 distinct targets into 64-slot queue
    //    retains the exact latest 64 distinct targets with intact (pid, hwnd) pairs
    for (std::uint32_t i = 0; i < 80; ++i) {
        const std::uint32_t pid = 5000 + i;
        const std::uint64_t hwnd = (static_cast<std::uint64_t>(pid) << 16) | 0x1234u;
        ResetQueuePush(queue, pid, hwnd);
    }
    EXPECT(queue.count == ResetQueueData::kCapacity);
    const auto burst = ResetQueueDrain(queue, cursor);
    EXPECT(burst.size() == ResetQueueData::kCapacity);
    EXPECT(burst.front().pid == 5000 + 16);
    EXPECT(burst.back().pid == 5000 + 79);
    for (std::size_t i = 0; i < burst.size(); ++i) {
        const std::uint64_t expected_hwnd =
            (static_cast<std::uint64_t>(burst[i].pid) << 16) | 0x1234u;
        EXPECT(burst[i].window_id == expected_hwnd);
        if (i > 0) {
            EXPECT(burst[i].seq > burst[i - 1].seq);
        }
    }

    // 5. Abandoned mutex recovery: corrupt head/count & inject invalid entries -> sanitize recovers
    {
        ResetQueueData broken{};
        ResetQueueInit(broken);
        broken.next_seq = 10;
        broken.head = 0;
        broken.count = 999;  // corrupted count > kCapacity
        broken.entries[0] = ResetQueueEntry{11, kPidA, kHwndA, 100};
        broken.entries[1] = ResetQueueEntry{};  // incomplete write before crash
        broken.entries[2] = ResetQueueEntry{12, kPidB, kHwndB, 200};
        ResetQueueSanitizeAfterAbandon(broken);
        EXPECT(broken.head == 0);
        EXPECT(broken.count == 2);
        EXPECT(broken.next_seq == 12);
        std::int32_t rec_cursor = 0;
        const auto recovered = ResetQueueDrain(broken, rec_cursor);
        EXPECT(recovered.size() == 2);
        EXPECT(recovered[0].pid == kPidA && recovered[1].pid == kPidB);
        EXPECT(recovered[0].generation == 100 && recovered[1].generation == 200);
        // Queue continues accepting new events normally after abandon recovery
        EXPECT(ResetQueuePush(broken, kPidC, kHwndC) == 13);
        const auto post_rec = ResetQueueDrain(broken, rec_cursor);
        EXPECT(post_rec.size() == 1 && post_rec[0].pid == kPidC);

        // Out-of-range head recovery
        broken.head = 999;
        broken.count = 5;
        ResetQueueSanitizeAfterAbandon(broken);
        EXPECT(broken.head == 0 && broken.count == 0);
    }

    // 6. True multi-threaded producer/consumer stress test:
    //    4 producer threads push 2000 events each while 1 consumer drains concurrently.
    //    Verify ZERO mixed/torn (pid, hwnd) payloads and strictly monotonic seqs.
    {
        ResetQueueData mt_queue{};
        ResetQueueInit(mt_queue);
        std::mutex mt_mutex;
        std::atomic<bool> producers_done{false};
        std::atomic<std::size_t> total_drained{0};
        std::atomic<bool> integrity_ok{true};

        constexpr int kProducers = 4;
        constexpr int kEventsPerProducer = 2000;

        std::thread consumer([&] {
            std::int32_t c_cursor = 0;
            std::int32_t last_seq = 0;
            for (;;) {
                std::vector<ExternalResetEvent> batch;
                {
                    std::lock_guard<std::mutex> lock(mt_mutex);
                    batch = ResetQueueDrain(mt_queue, c_cursor);
                }
                for (const auto& ev : batch) {
                    const std::uint64_t expected_hwnd =
                        (static_cast<std::uint64_t>(ev.pid) << 16) ^ 0x5A5Au;
                    if (ev.window_id != expected_hwnd || ev.seq <= last_seq) {
                        integrity_ok.store(false, std::memory_order_relaxed);
                    }
                    last_seq = ev.seq;
                }
                total_drained.fetch_add(batch.size(), std::memory_order_relaxed);
                if (producers_done.load(std::memory_order_acquire) && batch.empty()) {
                    // One final drain after producers_done to catch tail events.
                    std::lock_guard<std::mutex> lock(mt_mutex);
                    batch = ResetQueueDrain(mt_queue, c_cursor);
                    for (const auto& ev : batch) {
                        const std::uint64_t expected_hwnd =
                            (static_cast<std::uint64_t>(ev.pid) << 16) ^ 0x5A5Au;
                        if (ev.window_id != expected_hwnd || ev.seq <= last_seq) {
                            integrity_ok.store(false, std::memory_order_relaxed);
                        }
                        last_seq = ev.seq;
                    }
                    total_drained.fetch_add(batch.size(), std::memory_order_relaxed);
                    break;
                }
            }
        });

        std::vector<std::thread> producers;
        for (int p = 0; p < kProducers; ++p) {
            producers.emplace_back([&, p] {
                for (int i = 0; i < kEventsPerProducer; ++i) {
                    const std::uint32_t pid =
                        static_cast<std::uint32_t>(10000 + p * 1000 + (i % 16));
                    const std::uint64_t hwnd =
                        (static_cast<std::uint64_t>(pid) << 16) ^ 0x5A5Au;
                    std::lock_guard<std::mutex> lock(mt_mutex);
                    ResetQueuePush(mt_queue, pid, hwnd);
                }
            });
        }
        for (auto& t : producers) {
            t.join();
        }
        producers_done.store(true, std::memory_order_release);
        consumer.join();

        EXPECT(integrity_ok.load());
        EXPECT(total_drained.load() > 0);
        EXPECT(mt_queue.next_seq == kProducers * kEventsPerProducer);
    }
}

void TestDetourPatchVerification() {
    using namespace doubao_table::target;

    const std::uintptr_t site = 0x14101274bULL;
    const unsigned char forward[5] = {0xe9, 0x23, 0x01, 0, 0};
    const unsigned char backward[5] = {0xe9, 0x00, 0xf0, 0xff, 0xff};
    const unsigned char original[5] = {0x45, 0x84, 0xff, 0x75, 0x28};
    std::uintptr_t target = 0;
    EXPECT(ValidateDetourPatch(forward, sizeof(forward), site, target));
    EXPECT(target == site + 5 + 0x123);
    EXPECT(ValidateDetourPatch(backward, sizeof(backward), site, target));
    EXPECT(target == site + 5 - 0x1000);
    EXPECT(!ValidateDetourPatch(original, sizeof(original), site, target));
    EXPECT(!ValidateDetourPatch(forward, sizeof(forward) - 1, site, target));
    EXPECT(!ValidateDetourPatch(backward, sizeof(backward), 0x0ffb, target));
    EXPECT(!ValidateDetourPatch(backward, sizeof(backward), 0x0ffa, target));

    const unsigned char prologue[4] = {0x55, 0x48, 0x89, 0xe5};
    const unsigned char wrong_prologue[4] = {0x55, 0x48, 0x89, 0xe4};
    EXPECT(MatchesDetourRelayPrologue(prologue, sizeof(prologue)));
    EXPECT(!MatchesDetourRelayPrologue(wrong_prologue, sizeof(wrong_prologue)));
    EXPECT(!MatchesDetourRelayPrologue(prologue, sizeof(prologue) - 1));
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

    // 5. Exact PE identity policy (only verified builds are supported; unknown rejected)
    {
        EXPECT(MatchExactDoubaoPe(kImageMachineAmd64, kV11112Timestamp, kV11112ImageSize) ==
               ExactDoubaoVersion::V1_1_1_12);
        EXPECT(MatchExactDoubaoPe(kImageMachineAmd64, kV11113Timestamp, kV11113ImageSize) ==
               ExactDoubaoVersion::V1_1_1_13);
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

DiagEvent MakeTestEvent(DiagRole role, std::uint64_t seq) {
    DiagEvent event{};
    event.role = role;
    event.level = DiagLevel::Info;
    event.event_id = DiagEventId::RawChange;
    event.qpc_ticks = seq + 1;
    event.producer_seq = seq;
    event.session_id = 91;
    event.pid = 100;
    event.tid = 101;
    event.config_epoch = 2;
    return event;
}

void TestDiagTransport() {
    auto pool = std::make_unique<DiagTransportPool>();
    auto& delayed = pool->normal.slots[0];
    EXPECT(diag_atomic::CompareExchange(delayed.state, Writing, Free) == Free);
    constexpr unsigned passes = 4096;
    for (unsigned i = 0; i < passes; ++i) {
        const auto event = MakeTestEvent(DiagRole::Loader, i);
        EXPECT(pool->TryPush(event));
        unsigned received = 0;
        pool->VisitSlots([&](DiagSlot& slot) {
            DiagEvent copy{};
            if (DiagTransportPool::TryPop(slot, copy)) {
                EXPECT(copy.producer_seq == i);
                ++received;
            }
        });
        EXPECT(received == 1);
        EXPECT(diag_atomic::Load(delayed.state) == Writing);
    }
    delayed.event = MakeTestEvent(DiagRole::Client, 4400);
    diag_atomic::Store(delayed.state, Ready);
    DiagEvent completed{};
    EXPECT(DiagTransportPool::TryPop(delayed, completed));
    EXPECT(completed.producer_seq == 4400);
    EXPECT(diag_atomic::Load(delayed.state) == Free);
    EXPECT(pool->normal.Drops() == 0);

    for (auto& slot : pool->normal.slots) {
        diag_atomic::Store(slot.state, Writing);
    }
    EXPECT(!pool->TryPush(MakeTestEvent(DiagRole::Service, 2)));
    auto warning = MakeTestEvent(DiagRole::Service, 3);
    warning.level = DiagLevel::Warn;
    EXPECT(pool->TryPush(warning));
    for (auto& slot : pool->priority.slots) {
        diag_atomic::Store(slot.state, Writing);
    }
    EXPECT(!pool->TryPush(warning));
    EXPECT(pool->normal.Drops() == 1);
    EXPECT(pool->priority.Drops() == 1);
}

void TestDiagTransportConcurrent() {
    auto pool = std::make_unique<DiagTransportPool>();
    constexpr unsigned producers = 6;
    constexpr unsigned per_producer = 5000;
    std::atomic<unsigned> finished{0};
    std::atomic<unsigned> accepted{0};
    std::atomic<bool> start{false};
    std::vector<std::thread> threads;
    for (unsigned i = 0; i < producers; ++i) {
        threads.emplace_back([&, i] {
            while (!start.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            for (unsigned k = 0; k < per_producer; ++k) {
                const auto id = i * per_producer + k;
                auto event = MakeTestEvent(static_cast<DiagRole>(i % 3), id);
                event.level = i % 2 ? DiagLevel::Warn : DiagLevel::Info;
                event.pid = i + 100;
                event.args[7] = event.session_id ^ (id * 347u) ^ event.pid;
                if (pool->TryPush(event)) {
                    accepted.fetch_add(1, std::memory_order_relaxed);
                }
            }
            finished.fetch_add(1, std::memory_order_release);
        });
    }
    std::vector<bool> visited(producers * per_producer, false);
    unsigned count = 0;
    const auto drain = [&] {
        pool->VisitSlots([&](DiagSlot& slot) {
            DiagEvent event{};
            if (!DiagTransportPool::TryPop(slot, event)) {
                return;
            }
            const auto id = event.producer_seq;
            EXPECT(id < visited.size());
            EXPECT(!visited[id]);
            EXPECT(event.pid == id / per_producer + 100);
            EXPECT(event.qpc_ticks == id + 1);
            EXPECT(event.args[7] == (91 ^ (id * 347) ^ event.pid));
            EXPECT(event.role == static_cast<DiagRole>((event.pid - 100) % 3));
            visited[id] = true;
            ++count;
        });
    };
    start.store(true, std::memory_order_release);
    while (finished.load(std::memory_order_acquire) < producers) {
        drain();
        std::this_thread::yield();
    }
    for (auto& thread : threads) {
        thread.join();
    }
    drain();
    EXPECT(count != 0);
    EXPECT(count == accepted.load());
    EXPECT(count + pool->normal.Drops() + pool->priority.Drops() == producers * per_producer);
}

void TestFlightRecorder() {
    auto recorder = std::make_unique<FlightRecorder>();
    for (unsigned i = 0; i < 4096; ++i) {
        recorder->Record(MakeTestEvent(DiagRole::Loader, 3 * i));
    }
    for (unsigned i = 0; i < 2048; ++i) {
        recorder->Record(MakeTestEvent(DiagRole::Service, 3 * (2047 - i) + 1));
    }
    for (unsigned i = 0; i < 6144; ++i) {
        recorder->Record(MakeTestEvent(DiagRole::Client, 3 * i + 2));
    }
    const auto frozen = recorder->Freeze();
    EXPECT(frozen.size() == FlightRecorder::kCapacity);
    EXPECT(recorder->Overwritten() == 4096);
    EXPECT(std::is_sorted(frozen.begin(), frozen.end(),
                          [](const auto& a, const auto& b) { return a.qpc_ticks < b.qpc_ticks; }));
    std::array<unsigned, 3> counts{};
    for (const auto& event : frozen) {
        ++counts[static_cast<unsigned>(event.role)];
    }
    EXPECT(counts[0] == 4096 && counts[1] == 2048 && counts[2] == 2048);
    EXPECT(frozen.front().role == DiagRole::Loader && frozen.front().qpc_ticks == 1);
    EXPECT(frozen.back().role == DiagRole::Client && frozen.back().producer_seq == 18431);
    recorder->Record(MakeTestEvent(DiagRole::Loader, 24600));
    EXPECT(frozen.front().qpc_ticks == 1);
}

void TestDiagFormat() {
    EXPECT(EscapeDiagValue("UTF-8 鹤\r\n\"\\") == R"diag("UTF-8 鹤\r\n\"\\")diag");
    const std::string raw = "PRIVATE-TYPED-CODE";
    const std::string word = "PRIVATE-CANDIDATE";
    const std::string window = "PRIVATE-TITLE";
    const std::string pipe = "PRIVATE-PIPE";
    auto event = MakeTestEvent(DiagRole::Loader, 20);
    event.flags = kDiagFlagDeferred;
    event.args[0] = static_cast<unsigned>(RawOperation::Clear);
    event.args[1] = static_cast<unsigned>(RawReason::ExternalReset);
    event.args[2] = 27;
    event.args[3] = raw.size();
    event.args[4] = 0;
    event.args[5] = 64;
    event.args[6] = 72;
    event.args[7] = 1;
    const DiagClock clock{10, 1000000, 0};
    const auto line = FormatDiagEvent(event, clock);
    EXPECT(line ==
           "1970-01-01T00:00:00.000011Z qpc_us=11 session=91 pid=100 tid=101 started=0 "
           "role=loader level=INFO event=raw_change seq=20 cfg=2 deferred=1 op=clear "
           "reason=external_reset window_id=27 len_before=18 len_after=0 gen=64 "
           "raw_seq=72 published=1\n");
    DiagManifest manifest{};
    manifest.clock = clock;
    manifest.observed_roles = 5;
    manifest.stranded_slots = 1;
    manifest.manual = true;
    const auto summary = FormatDiagManifest(manifest);
    EXPECT(summary.find("missing_roles=2") != std::string::npos);
    EXPECT(summary.find("completion_marker=complete") != std::string::npos);
    const auto health = FormatDiagHealth({}, {HealthVerdict::ServiceSilent, 3, true});
    EXPECT(health.find("verdict=service_silent") != std::string::npos);
    const auto output = line + summary + health;
    for (const auto& sensitive : {raw, word, window, pipe}) {
        EXPECT(output.find(sensitive) == std::string::npos);
    }
    event.event_id = static_cast<DiagEventId>(UINT16_MAX);
    EXPECT(!ValidDiagEvent(event));
    EXPECT(FormatDiagEvent(event, clock).find(" event=unknown ") != std::string::npos);
    event.event_id = DiagEventId::CandidateSkip;
    event.args[2] = kDiagNa;
    event.args[3] = UINT32_MAX;
    event.args[7] = kDiagNotRun;
    const auto failure = FormatDiagEvent(event, clock);
    EXPECT(failure.find("ipc_stage=na win32_error=4294967295") != std::string::npos);
    EXPECT(failure.find("read_status=not_run") != std::string::npos);
    EXPECT(FormatDiagUtc(-1) == "1969-12-31T23:59:59.999999Z");
}

void TestDiagCategoryNames() {
    const DiagClock clock{10, 1000000, 0};
    auto event = MakeTestEvent(DiagRole::Loader, 20);
    const auto expect_field = [&](DiagEventId id, std::size_t slot, auto value,
                                  std::string_view field) {
        event.event_id = id;
        std::fill(std::begin(event.args), std::end(event.args), kDiagNa);
        event.args[slot] = static_cast<std::uint64_t>(value);
        const auto line = FormatDiagEvent(event, clock);
        EXPECT(line.find(field) != std::string::npos);
    };
    expect_field(DiagEventId::LoaderOperation, 0, LoaderOperationKind::UnloadStaleClient,
                 " operation=unload_stale_client ");
    expect_field(DiagEventId::LoaderOperation, 0, LoaderOperationKind::StartDiagnostics,
                 " operation=start_diagnostics ");
    expect_field(DiagEventId::LoaderOperation, 0, 7u, " operation=unknown ");
    expect_field(DiagEventId::ServiceAttempt, 2, ServiceAttemptResult::Aborted, " result=aborted ");
    expect_field(DiagEventId::ServiceHealthCheck, 4, ServiceContractSource::FileProfile,
                 " contract_source=file_profile ");
    expect_field(DiagEventId::ServiceRecovery, 5, ServiceRecoveryStage::TerminateService,
                 " stage=terminate_service\n");
    expect_field(DiagEventId::LlLifecycle, 0, LlLifecycleOp::Uninstall, " op=uninstall ");
    expect_field(DiagEventId::IpcReadResult, 0, IpcReadSlot::CandidateReadyCode,
                 " slot=candidate_ready ");
    expect_field(DiagEventId::IpcReadResult, 0, kDiagNa, " slot=na ");
    expect_field(DiagEventId::IpcReadResult, 0, UINT32_MAX, " slot=unknown ");
    expect_field(DiagEventId::PumpTick, 1, PumpStage::RefreshCodeTable,
                 " stage=refresh_code_table ");
    expect_field(DiagEventId::PumpGap, 1, PumpStage::DispatchAction, " stage=dispatch_action ");
    expect_field(DiagEventId::SettingsEffective, 1, SettingsSource::TrayOff, " source=tray_off ");
    expect_field(DiagEventId::SelectionDecision, 0, SelectionRoute::Native, " route=native ");
    expect_field(DiagEventId::AsyncAction, 0, AsyncActionKind::PageKey, " action=page_key ");
    expect_field(DiagEventId::SyntheticInput, 0, SyntheticActionKind::FlushLiteral,
                 " action=flush_literal ");
    expect_field(DiagEventId::ImeProbe, 2, ImeConversionResult::Native, " imm=native ");
    expect_field(DiagEventId::ImeProbe, 7, ImeProbeSource::KeyboardLayout,
                 " source=keyboard_layout\n");
    expect_field(DiagEventId::ServicePrepare, 0, ServicePrepareStage::DetectProfile,
                 " stage=detect_profile ");
    expect_field(DiagEventId::LayoutVerify, 0, LayoutVerifyStage::InputState,
                 " stage=input_state ");
    expect_field(DiagEventId::LayoutVerify, 2, HookStrategy::CandidateBuilderDetour,
                 " strategy=candidate_builder_detour ");
    expect_field(DiagEventId::ServiceInstallResult, 5, ServiceInstallStage::CompareOriginal,
                 " stage=compare_original\n");
    expect_field(DiagEventId::ServiceIntegrity, 3, IntegrityStage::VerifySite,
                 " stage=verify_site ");
    expect_field(DiagEventId::ServiceIntegrity, 6, IntegrityObserver::Loader, " observer=loader ");
    expect_field(DiagEventId::ClientRegistration, ClientRegistrationArgs::kResult,
                 ClientRegResult::Registered, " result=registered ");
    expect_field(DiagEventId::ClientMessage, 0, ClientMessageClass::ImeEndComposition,
                 " message_class=ime_end_composition ");
    expect_field(DiagEventId::ClientInterfaceState, 3, ClientInterfaceStage::RestoreProtect,
                 " stage=restore_protect ");
    expect_field(DiagEventId::ClientUninstall, 3, ClientUninstallSource::LoaderShutdown,
                 " source=loader_shutdown ");
    expect_field(DiagEventId::CompositionProbe, 2, TsfProbeStage::GetFocus,
                 " tsf_stage=get_focus ");
    expect_field(DiagEventId::RawDecision, 1, RawKey::Digit, " key_class=digit ");
    expect_field(DiagEventId::BridgeKeyResult, 0, BridgeRoute::CancelEmptyRaw,
                 " route=cancel_empty_raw ");
    expect_field(DiagEventId::BridgeEcho, 3, BridgeEchoSource::BridgeSession,
                 " source=bridge_session ");
    expect_field(DiagEventId::BridgeSessionReset, 1, BridgeResetReason::CompositionEnded,
                 " reason=composition_ended ");

    expect_field(DiagEventId::PayloadResolve, 0, PayloadSource::EmbeddedDll,
                 " source=embedded_dll ");
    EXPECT(FormatDiagManifest({}).find(" protocol=9 ") != std::string::npos);
}

void TestDiagHealth() {
    DiagHealthEvaluator evaluator;
    HealthSnapshot sample;
    sample.session_id = 1;
    sample.service_pid = 9;
    sample.service_creation_time = 100;
    sample.service_observed = true;
    sample.foreground_id = 51;
    const auto next = [&] {
        sample.now_ms += 2000;
        return evaluator.Sample(sample);
    };
    EXPECT(next().verdict == HealthVerdict::Unknown);
    EXPECT(next().verdict == HealthVerdict::Idle);
    sample.insert_enabled = false;
    EXPECT(next().verdict == HealthVerdict::Disabled);
    sample.insert_enabled = true;
    EXPECT(next().verdict == HealthVerdict::Unknown);
    sample.composition_active = true;
    ++sample.ll_enters;
    ++sample.non_empty_raw_publishes;
    ++sample.raw_seq;
    ++sample.candidate_ready_seq;
    ++sample.service_calls;
    EXPECT(next().verdict == HealthVerdict::Healthy); // short code without a cache acknowledgement
    ++sample.no_plan_count;
    EXPECT(next().verdict == HealthVerdict::Healthy);
    ++sample.dedup_count;
    EXPECT(next().verdict == HealthVerdict::Healthy);
    ++sample.plan_count;
    ++sample.failed_plans;
    EXPECT(next().verdict == HealthVerdict::NoInsert);
    ++sample.plan_count;
    ++sample.service_inserts;
    EXPECT(next().verdict == HealthVerdict::Healthy);
    sample.pump_age_ms = 4001;
    EXPECT(next().verdict == HealthVerdict::PumpStall);
    EXPECT(!next().snapshot);
    EXPECT(next().snapshot);
    for (unsigned i = 0; i < 29; ++i) EXPECT(!next().snapshot);
    EXPECT(next().snapshot);
    sample.pump_age_ms = 0;
    sample.ll_expected = true;
    EXPECT(next().verdict == HealthVerdict::LlSilent);
    EXPECT(!next().snapshot);
    EXPECT(next().snapshot);
    sample.ll_expected = false;
    ++sample.non_empty_raw_publishes;
    ++sample.diag_drops;
    EXPECT(next().verdict == HealthVerdict::Unknown);
    for (unsigned i = 1; i <= 3; ++i) {
        ++sample.non_empty_raw_publishes;
        ++sample.ll_enters;
        const auto alarm = next();
        EXPECT(alarm.verdict == HealthVerdict::ServiceSilent);
        EXPECT(alarm.snapshot == (i == 3));
    }
    ++sample.service_creation_time;
    sample.service_calls = 0;
    EXPECT(next().verdict == HealthVerdict::ServiceChanged); // same PID, new instance
    sample.service_observed = false;
    ++sample.non_empty_raw_publishes;
    EXPECT(next().verdict == HealthVerdict::Unknown);
    ++sample.foreground_id;
    EXPECT(next().verdict == HealthVerdict::Unknown);
    ++sample.session_id;
    EXPECT(next().verdict == HealthVerdict::Unknown);
}

}  // namespace

int main() {
    TestUtf8Helpers();
    TestAliasEngine();
    TestCodeTableAndAliasExcludesAbbreviated();
    TestPipelineRules();
    TestShuangpinAbbreviatedSentenceBridge();
    TestBridgeSessionCalibration();
    TestRawKeyState();
    TestCapsLockResync();
    TestCompositionResetGenerations();
    TestRawBufferAndBridgeEndToEnd();
    TestMultiClientResetQueue();
    TestDetourPatchVerification();
    TestPagingCallPatchVerification();
    TestSchemeOverrides();
    TestDiagTransport();
    TestDiagTransportConcurrent();
    TestFlightRecorder();
    TestDiagFormat();
    TestDiagCategoryNames();
    TestDiagHealth();
    std::cout << "All core tests passed (" << g_passed << " assertions).\n";
    return 0;
}
