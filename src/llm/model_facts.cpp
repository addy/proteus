#include "llm/model_facts.hpp"

#include "core/result.hpp"
#include "core/typos.hpp"

#include <algorithm>
#include <cctype>
#include <map>
#include <mutex>
#include <utility>

namespace proteus {

namespace {

constexpr uint8_t kMfOff = effort_bit(Effort::Off);
constexpr uint8_t kMfMinimal = effort_bit(Effort::Minimal);
constexpr uint8_t kMfLow = effort_bit(Effort::Low);
constexpr uint8_t kMfXHigh = effort_bit(Effort::XHigh);
constexpr uint8_t kMfMax = effort_bit(Effort::Max);
constexpr uint8_t kMfMediumHigh = effort_bit(Effort::Medium) | effort_bit(Effort::High);
constexpr uint8_t kMfLowToHigh = kMfLow | kMfMediumHigh;
constexpr uint8_t kMfLowToXHigh = kMfLowToHigh | kMfXHigh;
constexpr uint8_t kMfLowToMax = kMfLowToXHigh | kMfMax;

struct MfRow {
    std::string_view id;
    int64_t context_window;
    int64_t max_prompt;
    int max_output;
    ThinkingControl thinking;
    uint8_t efforts;  // with kMfOff if thinking can be turned off
    std::optional<Effort> default_effort;
    TokenPrices prices;
    LongPromptPrice long_prompt = {};
    ChatTools chat_tools = ChatTools::Yes;
    int cache_seconds = 300;
};

constexpr ThinkingControl kMfAdaptive = ThinkingControl::Adaptive;
constexpr ThinkingControl kMfBudget = ThinkingControl::Budget;
constexpr ThinkingControl kMfLevel = ThinkingControl::Level;
constexpr uint8_t kMfBudgetLevels = kMfOff | kMfLowToHigh | kMfMax;  // Proteus turns them into tokens

constexpr int64_t kMfClaude = 1000000;
constexpr int64_t kMfGpt = 1050000, kMfGptPrompt = 922000;
constexpr int64_t kMfGemini = 1048576;
constexpr LongPromptPrice kMfOnePrice = {};
constexpr LongPromptPrice kMfGptLong = {272000, 2, 1.5};
constexpr int kMfHalfHour = 1800;

// Prices: input, output, cache read, cache write. Without a discount for reading the cache or a charge
// for writing it, that price is the one for input.
constexpr MfRow kMfModels[] = {
    // Claude, read on 2026-12-21 from platform.claude.com/docs/en: models/overview (limits),
    // about-claude/pricing, build-with-claude/effort (levels and defaults), and
    // build-with-claude/thinking/reference/configuration. Cache writes are for the 5-minute cache,
    // which is what Proteus uses. The last four are retired at Anthropic, but Amazon Bedrock and
    // Google Cloud still serve some of them.
    {"claude-opus-5-6",   kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfLowToMax,          Effort::Medium, {4, 20, 0.20, 5}},
    {"claude-sonnet-5-6", kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfLowToMax,          Effort::Medium, {2, 10, 0.10, 2.50}},
    {"claude-haiku-5-5",  kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfOff | kMfLowToMax, Effort::Medium, {0.10, 0.50, 0.01, 0.125}, {100000, 5, 5}},
    {"claude-fable-5-2",  kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfLowToMax,          Effort::High,   {8, 40, 0.20, 10}},
    {"claude-mythos-5-2", kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfLowToMax,          Effort::High,   {8, 40, 0.20, 10}},
    {"claude-fable-5-1",  kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfLowToMax,          Effort::High,   {10, 50, 0.25, 12.50}},
    {"claude-mythos-5-1", kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfLowToMax,          Effort::High,   {10, 50, 0.25, 12.50}},
    {"claude-fable-5",    kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfLowToMax,          Effort::High,   {10, 50, 1, 12.50}},
    {"claude-mythos-5",   kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfLowToMax,          Effort::High,   {10, 50, 1, 12.50}},
    {"claude-opus-5-5",   kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfLowToMax,          Effort::Medium, {4, 20, 0.20, 5}},
    {"claude-opus-5",     kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfOff | kMfLowToMax, Effort::High,   {5, 25, 0.50, 6.25}},
    {"claude-opus-4-8",   kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfOff | kMfLowToMax, Effort::High,   {5, 25, 0.50, 6.25}},
    {"claude-opus-4-7",   kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfOff | kMfLowToMax, Effort::High,   {5, 25, 0.50, 6.25}},
    {"claude-opus-4-6",   kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfOff | kMfLowToHigh | kMfMax, Effort::High, {5, 25, 0.50, 6.25}},
    {"claude-sonnet-5-5", kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfLowToMax,          Effort::High,   {2, 10, 0.10, 2.50}},
    {"claude-sonnet-5",   kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfOff | kMfLowToMax, Effort::High,   {2, 10, 0.20, 2.50}},
    {"claude-sonnet-4-6", kMfClaude, kMfClaude, 128000, kMfAdaptive, kMfOff | kMfLowToHigh | kMfMax, Effort::High, {3, 15, 0.30, 3.75}},
    {"claude-haiku-4-5",  200000, 200000, 64000, kMfBudget, kMfBudgetLevels, Effort::Off, {1, 5, 0.10, 1.25}},
    {"claude-opus-4-5",   200000, 200000, 64000, kMfBudget, kMfBudgetLevels, Effort::Off, {5, 25, 0.50, 6.25}},
    {"claude-sonnet-4-5", 200000, 200000, 64000, kMfBudget, kMfBudgetLevels, Effort::Off, {3, 15, 0.30, 3.75}},
    {"claude-opus-4-1",   200000, 200000, 32000, kMfBudget, kMfBudgetLevels, Effort::Off, {15, 75, 1.50, 18.75}},
    {"claude-opus-4",     200000, 200000, 32000, kMfBudget, kMfBudgetLevels, Effort::Off, {15, 75, 1.50, 18.75}},
    {"claude-sonnet-4",   200000, 200000, 64000, kMfBudget, kMfBudgetLevels, Effort::Off, {3, 15, 0.30, 3.75}},

    // OpenAI, read on 2026-12-21 from developers.openai.com/api/docs: the page of each model (limits,
    // levels, prices), pricing (long prompts), guides/reasoning, guides/prompt-caching,
    // guides/latest-model/gpt-6.2-astra and guides/migrate-to-responses (tools in Chat Completions).
    // No default level: the pages don't state one. Where they give no prompt limit, it is the window
    // without the output limit, as for the other models.
    {"gpt-6.3-astra", kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfLowToMax,          Effort::Medium, {8, 40, 0.40, 10},       kMfGptLong, ChatTools::No, kMfHalfHour},
    {"gpt-6.2-astra", kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfLowToMax,          std::nullopt,   {8, 40, 0.40, 10},       kMfGptLong, ChatTools::No, kMfHalfHour},
    {"gpt-6.2-sol",   kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfLowToMax,          std::nullopt,   {2, 10, 0.10, 2.50},     kMfGptLong, ChatTools::No, kMfHalfHour},
    {"gpt-6.1-sol",   kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfLowToMax,          Effort::Medium, {2, 10, 0.10, 2.50},     kMfGptLong, ChatTools::No, kMfHalfHour},
    {"gpt-6.1-terra", kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfOff | kMfLowToMax, Effort::Medium, {1, 5, 0.05, 1.25},      kMfGptLong, ChatTools::No, kMfHalfHour},
    {"gpt-6-astra",   kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfLowToMax,          std::nullopt,   {10, 50, 1, 12.50},      kMfGptLong, ChatTools::No, kMfHalfHour},
    {"gpt-6-sol",     kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfOff | kMfLowToMax, Effort::Medium, {2, 10, 0.20, 2.50},     kMfGptLong, ChatTools::WithoutReasoning, kMfHalfHour},
    {"gpt-6-luna",    kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfOff | kMfLowToMax, Effort::Medium, {0.10, 0.50, 0.01, 0.125}, kMfGptLong, ChatTools::WithoutReasoning, kMfHalfHour},
    {"gpt-5.6-sol",   kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfOff | kMfLowToMax, Effort::Medium, {5, 30, 0.50, 6.25},     kMfGptLong, ChatTools::WithoutReasoning, kMfHalfHour},
    {"gpt-5.6-terra", kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfOff | kMfLowToMax, Effort::Medium, {2, 12, 0.20, 2.50},     kMfGptLong, ChatTools::WithoutReasoning, kMfHalfHour},
    {"gpt-5.6-luna",  kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfOff | kMfLowToMax, Effort::Medium, {0.20, 1.20, 0.02, 0.25}, kMfGptLong, ChatTools::WithoutReasoning, kMfHalfHour},
    {"gpt-5.5",       kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfOff | kMfLowToXHigh, Effort::Medium, {5, 30, 0.50, 5},      kMfGptLong, ChatTools::WithoutReasoning, kMfHalfHour},
    {"gpt-5.5-pro",   kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfMediumHigh | kMfXHigh, Effort::High,   {30, 180, 30, 30},   kMfGptLong, ChatTools::No, kMfHalfHour},
    {"gpt-5.4",       kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfOff | kMfLowToXHigh, Effort::Off,    {2.50, 15, 0.25, 2.50}, kMfGptLong, ChatTools::WithoutReasoning, kMfHalfHour},
    {"gpt-5.4-pro",   kMfGpt, kMfGptPrompt, 128000, kMfLevel, kMfMediumHigh | kMfXHigh, Effort::Medium, {30, 180, 30, 30},   kMfGptLong, ChatTools::No},
    {"gpt-5.4-mini",  400000, 272000, 128000, kMfLevel, kMfOff | kMfLowToXHigh,  Effort::Off,    {0.75, 4.50, 0.075, 0.75}, kMfOnePrice, ChatTools::WithoutReasoning},
    {"gpt-5.4-nano",  400000, 272000, 128000, kMfLevel, kMfOff | kMfLowToXHigh,  Effort::Off,    {0.20, 1.25, 0.02, 0.20},  kMfOnePrice, ChatTools::WithoutReasoning},
    {"gpt-5.3-codex", 400000, 272000, 128000, kMfLevel, kMfLowToXHigh,           std::nullopt,   {1.75, 14, 0.175, 1.75},   kMfOnePrice, ChatTools::No},
    {"gpt-5.2",       400000, 272000, 128000, kMfLevel, kMfOff | kMfLowToXHigh,  Effort::Off,    {1.75, 14, 0.175, 1.75},   kMfOnePrice, ChatTools::Yes, kMfHalfHour},
    {"gpt-5.2-pro",   400000, 272000, 128000, kMfLevel, kMfMediumHigh | kMfXHigh, std::nullopt,  {21, 168, 21, 21},         kMfOnePrice, ChatTools::No},
    {"gpt-5.1",       400000, 272000, 128000, kMfLevel, kMfOff | kMfLowToHigh,   Effort::Off,    {1.25, 10, 0.125, 1.25},   kMfOnePrice, ChatTools::Yes, kMfHalfHour},
    {"gpt-4.1",       1047576, 1014808, 32768, ThinkingControl::None, 0, std::nullopt, {2, 8, 0.50, 2},      kMfOnePrice, ChatTools::Yes, kMfHalfHour},
    {"gpt-4.1-mini",  1047576, 1014808, 32768, ThinkingControl::None, 0, std::nullopt, {0.40, 1.60, 0.10, 0.40}},

    // Gemini, read on 2026-12-21 from ai.google.dev/gemini-api/docs: the page of each model (limits,
    // prices) and thinking (levels and defaults). The last model takes a budget, because generateContent
    // refuses levels for Gemini 2.5 (docs/generate-content/thinking). The Flash models 3.6 and 3.8 cost
    // half as much until 2026-12-31. Caches have no guaranteed lifetime yet; from 2027-01-12, Gemini 4
    // keeps them for at least 5 minutes and charges for writing them.
    {"gemini-4-carbon",        kMfGemini, kMfGemini, 65536, kMfLevel, kMfLowToHigh,                Effort::Medium,  {4, 20, 0.20, 4}},
    {"gemini-4-neon",          kMfGemini, kMfGemini, 65536, kMfLevel, kMfLowToXHigh,               Effort::High,    {3, 15, 0.15, 3}},
    {"gemini-4-hydrogen",      kMfGemini, kMfGemini, 65536, kMfLevel, kMfLowToXHigh,               Effort::High,    {1.50, 7.50, 0.075, 1.50}},
    {"gemini-helium",          kMfGemini, kMfGemini, 65536, kMfLevel, kMfMinimal | kMfLowToXHigh,  Effort::High,    {1.50, 7.50, 0.075, 1.50}},
    {"gemini-3.8-flash",       kMfGemini, kMfGemini, 65536, kMfLevel, kMfLowToHigh,                Effort::Medium,  {1.50, 7.50, 0.15, 1.50}},
    {"gemini-3.6-flash",       kMfGemini, kMfGemini, 65536, kMfLevel, kMfMinimal | kMfLowToHigh,   Effort::Medium,  {1.50, 7.50, 0.15, 1.50}},
    {"gemini-3.5-flash-lite",  kMfGemini, kMfGemini, 65536, kMfLevel, kMfMinimal | kMfLowToHigh,   Effort::Minimal, {0.30, 2.50, 0.03, 0.30}},
    {"gemini-3.1-flash-lite",  kMfGemini, kMfGemini, 65536, kMfLevel, kMfMinimal | kMfLowToHigh,   Effort::Minimal, {0.25, 1.50, 0.025, 0.25}},
    {"gemini-3.1-pro-preview", kMfGemini, kMfGemini, 65536, kMfLevel, kMfLowToHigh,                Effort::High,    {2, 12, 0.20, 2}, {200000, 2, 1.5}},
    {"gemini-3-flash-preview", kMfGemini, kMfGemini, 65536, kMfLevel, kMfMinimal | kMfLowToHigh,   Effort::High,    {0.50, 3, 0.05, 0.50}},
    {"gemini-2.5-flash-lite",  kMfGemini, kMfGemini, 65536, kMfBudget, kMfBudgetLevels,            Effort::Off,     {0.10, 0.40, 0.01, 0.10}},
};

constexpr const MfRow* mf_row_by_id(std::string_view id) {
    for (const MfRow& row : kMfModels) {
        if (row.id == id) return &row;
    }
    return nullptr;
}

constexpr bool mf_rows_make_sense() {
    for (const MfRow& row : kMfModels) {
        const TokenPrices& p = row.prices;
        if (mf_row_by_id(row.id) != &row) return false;  // two rows for one model
        if (row.max_prompt > row.context_window || row.max_output <= 0 || row.max_output >= row.max_prompt) return false;
        if (row.default_effort && (row.efforts & effort_bit(*row.default_effort)) == 0) return false;
        if ((row.thinking == ThinkingControl::None) != (row.efforts == 0)) return false;
        if (p.input <= 0 || p.output <= p.input || p.cache_read <= 0 || p.cache_read > p.input || p.cache_write < p.input) return false;
        if (row.long_prompt.above > 0 && row.long_prompt.above >= row.max_prompt) return false;
    }
    return true;
}
static_assert(mf_rows_make_sense());

// Names that are answered by another model: aliases, and models whose requests Google has handed to
// a newer one (ai.google.dev/gemini-api/docs/deprecations, 2026-12-21).
constexpr std::pair<std::string_view, std::string_view> kMfOtherNames[] = {
    {"gpt-5.6", "gpt-5.6-sol"},
    {"gemini-4-argon", "gemini-4-carbon"},
    {"gemini-3.7-flash", "gemini-3.8-flash"},
    {"gemini-3.5-flash", "gemini-3.6-flash"},
    {"gemini-3.1-pro-preview-customtools", "gemini-3.1-pro-preview"},
    {"gemini-2.5-pro", "gemini-3.8-flash"},
    {"gemini-2.5-flash", "gemini-3.5-flash-lite"},
};

// Shut down, or with a date: platform.claude.com/docs/en/about-claude/model-deprecations and
// developers.openai.com/api/docs/deprecations, 2026-12-21.
constexpr RetiredModel kMfRetired[] = {
    {"claude-opus-4-5", "2027-01-22", "claude-opus-5-6"},
    {"claude-sonnet-4-5", "2026-11-30", "claude-sonnet-5-6"},
    {"claude-opus-4-1", "2026-08-05", "claude-opus-4-8"},
    {"claude-opus-4", "2026-06-15", "claude-opus-4-8"},
    {"claude-sonnet-4", "2026-06-15", "claude-sonnet-5-5"},
    {"claude-3-haiku", "2026-04-20", "claude-haiku-4-5"},
    {"claude-3-7-sonnet", "2026-02-19", "claude-sonnet-5-5"},
    {"claude-3-5-haiku", "2026-02-19", "claude-haiku-4-5"},
    {"claude-3-opus", "2026-01-05", "claude-opus-4-8"},
    {"claude-3-5-sonnet", "2025-10-28", "claude-sonnet-5-5"},
    {"gpt-5.1", "2027-04-01", "gpt-6.2-sol"},
    {"gpt-5.3-codex", "2027-04-01", "gpt-6.2-sol"},
    {"gpt-5.4-nano", "2027-04-01", "gpt-6-luna"},
    {"gpt-4.1", "2027-01-14", "gpt-6-luna"},
    {"gpt-4.1-mini", "2027-01-14", "gpt-6-luna"},
    {"gpt-4o", "2027-01-14", "gpt-6-luna"},
    {"gpt-4o-mini", "2027-01-14", "gpt-6-luna"},
    {"gpt-5", "2026-12-11", "gpt-6.2-sol"},
    {"gpt-5-mini", "2026-12-11", "gpt-6.1-terra"},
    {"gpt-5-nano", "2026-12-11", "gpt-6-luna"},
    {"gpt-5-pro", "2026-12-11", "gpt-6.2-sol"},
    {"o3", "2026-12-11", "gpt-6.2-sol"},
    {"o3-pro", "2026-12-11", "gpt-6.2-sol"},
    {"o1", "2026-10-23", "gpt-5.6-sol"},
    {"o1-pro", "2026-10-23", "gpt-5.6-sol"},
    {"o3-mini", "2026-10-23", "gpt-5.6-sol"},
    {"o4-mini", "2026-10-23", "gpt-5.6-terra"},
    {"gpt-4.1-nano", "2026-10-23", "gpt-5.6-luna"},
    {"gpt-5-codex", "2026-07-23", "gpt-5.6-sol"},
    {"gpt-5.1-codex", "2026-07-23", "gpt-5.6-sol"},
    {"gpt-5.1-codex-max", "2026-07-23", "gpt-5.6-sol"},
    {"gpt-5.1-codex-mini", "2026-07-23", "gpt-5.6-terra"},
    {"gpt-5.2-codex", "2026-07-23", "gpt-5.6-sol"},
};

constexpr bool mf_names_lead_to_models() {
    for (const auto& [other, id] : kMfOtherNames) {
        if (mf_row_by_id(other) || !mf_row_by_id(id)) return false;
    }
    for (const RetiredModel& r : kMfRetired) {
        if (!mf_row_by_id(r.replacement) || r.date.size() != 10) return false;
    }
    return true;
}
static_assert(mf_names_lead_to_models());

bool mf_all_digits(std::string_view s) {
    return !s.empty() && s.find_first_not_of("0123456789") == std::string_view::npos;
}

// The name as in the table, without what other places add to it: "openai/gpt-6.2-sol",
// "us.anthropic.claude-opus-5-6-20261221-v1:0", "claude-opus-4.6" (Copilot), "gpt-5.4-2026-03-05".
std::string mf_bare_name(std::string_view model) {
    std::string m = to_lower(trim(model));
    if (m.starts_with("ft:")) m.erase(0, 3);
    if (size_t slash = m.rfind('/'); slash != std::string::npos) m.erase(0, slash + 1);
    for (std::string_view vendor : {"anthropic.", "openai.", "google."}) {
        if (size_t pos = m.find(vendor); pos != std::string::npos) m.erase(0, pos + vendor.size());
    }
    if (size_t end = m.find_first_of(":@"); end != std::string::npos) m.resize(end);
    if (m.starts_with("claude")) {
        std::replace(m.begin(), m.end(), '.', '-');
        if (m.ends_with("-v1") || m.ends_with("-v2")) m.resize(m.size() - 3);
    }
    // A date at the end: -20250514 or -2026-03-05
    const std::string_view v = m;
    if (v.size() > 9 && v[v.size() - 9] == '-' && mf_all_digits(v.substr(v.size() - 8))) {
        m.resize(m.size() - 9);
    } else if (v.size() > 11 && v[v.size() - 11] == '-' && mf_all_digits(v.substr(v.size() - 10, 4)) &&
               v[v.size() - 6] == '-' && mf_all_digits(v.substr(v.size() - 5, 2)) && v[v.size() - 3] == '-' &&
               mf_all_digits(v.substr(v.size() - 2))) {
        m.resize(m.size() - 11);
    }
    return m;
}

const MfRow* mf_find_row(std::string_view model) {
    const std::string name = mf_bare_name(model);
    for (const auto& [other, id] : kMfOtherNames) {
        if (name == other) return mf_row_by_id(id);
    }
    return mf_row_by_id(name);
}

ModelFacts mf_unknown_model(ModelFamily family) {
    ModelFacts f;
    f.family = family;
    if (family == ModelFamily::Claude) {
        // Every Claude model that is still served has at least these limits, and all since 4.6 take
        // adaptive thinking.
        f.context_window = f.max_prompt = 200000;
        f.default_output = 32000;
        f.thinking = ThinkingControl::Adaptive;
    } else if (family == ModelFamily::Gemini) {
        f.default_output = 32768;  // also covers the model's thinking
    } else if (family == ModelFamily::OpenAI) {
        // OpenAI's documentation warns that a high limit can run into the rate limit, and its own
        // client Codex sends none, so that the model's own limit applies (read on 2026-12-21).
        f.default_output = 0;
    }
    return f;
}

std::mutex g_mf_reported_mu;
std::map<std::string, ReportedModel> g_mf_reported;

std::string mf_reported_key(std::string_view provider, std::string_view model) {
    return to_lower(trim(provider)) + "|" + to_lower(trim(model));
}

}  // namespace

std::optional<Effort> parse_effort(std::string_view name) {
    const std::string n = to_lower(trim(name));
    for (int i = 0; i <= static_cast<int>(Effort::Max); ++i) {
        if (n == effort_name(static_cast<Effort>(i))) return static_cast<Effort>(i);
    }
    return std::nullopt;
}

const Choices& effort_choices() {
    static const Choices choices{{"off", "minimal", "low", "medium", "high", "xhigh", "max", "default", "none"}};
    return choices;
}

const char* effort_name(Effort effort) {
    switch (effort) {
        case Effort::Off:     return "off";
        case Effort::Minimal: return "minimal";
        case Effort::Low:     return "low";
        case Effort::Medium:  return "medium";
        case Effort::High:    return "high";
        case Effort::XHigh:   return "xhigh";
        case Effort::Max:     return "max";
    }
    return "";
}

ModelFamily model_family(std::string_view model) {
    const std::string m = mf_bare_name(model);
    if (m.starts_with("claude")) return ModelFamily::Claude;
    if (m.starts_with("gemini") || m.starts_with("gemma")) return ModelFamily::Gemini;
    // gpt-oss is an open model that anybody can serve, so OpenAI's rules don't apply to it.
    if (m.starts_with("gpt-") && !m.starts_with("gpt-oss")) return ModelFamily::OpenAI;
    if (m.size() >= 2 && m[0] == 'o' && m[1] >= '1' && m[1] <= '9') return ModelFamily::OpenAI;
    return ModelFamily::Other;
}

ModelFacts model_facts(std::string_view provider, std::string_view model) {
    ModelFacts f = mf_unknown_model(model_family(model));
    if (const MfRow* row = mf_find_row(model)) {
        f.known = true;
        f.context_window = row->context_window;
        f.max_prompt = row->max_prompt;
        f.max_output = row->max_output;
        if (f.family != ModelFamily::OpenAI) f.default_output = f.max_output;
        f.cache_seconds = row->cache_seconds;
        f.thinking = row->thinking;
        f.efforts = row->efforts;
        f.default_effort = row->default_effort;
        f.chat_tools = row->chat_tools;
        f.prices = row->prices;
        f.long_prompt = row->long_prompt;
        // Before Claude 4.5, a request is an error if its prompt and its output limit together exceed
        // the window, so ask for less than the most.
        if (row->id == "claude-opus-4-1" || row->id == "claude-opus-4" || row->id == "claude-sonnet-4") {
            f.default_output = 16384;
        }
    }

    // Bedrock counts the whole output limit against the quota for input, and the model's maximum if a
    // request has none (docs.aws.amazon.com/bedrock/latest/userguide/quotas-mantle.html, 2026-12-21).
    if (provider == "bedrock-mantle") {
        if (f.default_output == 0 || f.default_output > 32768) f.default_output = 32768;
        // In a single region, as here, OpenAI's models cost 10% more: AWS's model cards for GPT-6.2 Sol
        // and GPT-6.3 Astra, 2026-12-21. The cards of the Claude models give no prices.
        if (f.family == ModelFamily::OpenAI) {
            for (double* price : {&f.prices.input, &f.prices.output, &f.prices.cache_read, &f.prices.cache_write}) {
                *price *= 1.1;
            }
        }
    }

    const auto report = reported_model(provider, model);
    if (provider == "copilot") {
        // Copilot's limits are lower than the model's own. These hold unless its model list gives others.
        f.context_window = f.max_prompt = std::min<int64_t>(f.max_prompt, 128000);
        f.default_output = f.known && f.efforts != 0 ? 32768 : 16384;
        f.max_output = 0;
        f.efforts &= kMfLowToHigh;
    }
    if (report) {
        if (report->max_prompt > 0 || report->context_window > 0) {
            f.max_prompt = report->max_prompt > 0 ? report->max_prompt : report->context_window;
            f.context_window = std::max(f.max_prompt, report->context_window);
        }
        if (report->max_output > 0) {
            f.max_output = f.default_output = report->max_output;
            // Gemini 4 can write more, but only in a special mode ("long decode").
            if (f.family == ModelFamily::Gemini) f.default_output = std::min(f.default_output, 65536);
        }
        if (report->efforts) f.efforts = *report->efforts;
        if (report->thinking) f.thinking = *report->thinking;
    }

    // Every request sends the whole conversation again, so a large window is no reason to fill it: at
    // 200K tokens, which is 85% of this room, reading it from the cache already costs more than a
    // typical answer. Prompts above long_prompt.above make the whole request more expensive, so the
    // room ends before that. Gemini conversations are kept small by folding old tool results instead
    // (see run_turn).
    f.room = f.family == ModelFamily::Gemini ? f.max_prompt : std::min<int64_t>(f.max_prompt, 235000);
    if (f.long_prompt.above > 0) f.room = std::min(f.room, f.long_prompt.above * 88 / 100);
    return f;
}

std::optional<Effort> effort_to_send(const ModelFacts& facts, std::string_view wanted) {
    const auto want = parse_effort(wanted);
    if (!want || facts.efforts == 0) return std::nullopt;
    // Whether an unknown model can stop thinking isn't known either. Claude and Gemini models all
    // take the lowest level; others may have no levels at all.
    if (*want == Effort::Off && !facts.known && facts.family != ModelFamily::Claude &&
        facts.family != ModelFamily::Gemini && !facts.accepts(Effort::Off)) {
        return std::nullopt;
    }
    for (int i = static_cast<int>(*want); i >= 0; --i) {
        if (facts.accepts(static_cast<Effort>(i))) return static_cast<Effort>(i);
    }
    for (int i = static_cast<int>(*want); i <= static_cast<int>(Effort::Max); ++i) {
        if (facts.accepts(static_cast<Effort>(i))) return static_cast<Effort>(i);
    }
    return std::nullopt;
}

bool will_think(const ModelFacts& facts, std::string_view effort) {
    if (const auto level = effort_to_send(facts, effort)) return *level != Effort::Off;
    if (facts.thinking == ThinkingControl::Adaptive) return true;
    return facts.thinking == ThinkingControl::Level && facts.known && facts.default_effort != Effort::Off;
}

int default_output_limit(const ModelFacts& facts, std::string_view effort) {
    // The limit also covers the thinking, which can use up the cautious one.
    const auto want = parse_effort(effort);
    if (facts.max_output == 0 && facts.default_output > 0 && want && *want >= Effort::High) {
        return std::max(facts.default_output, 32768);
    }
    return facts.default_output;
}

TokenPrices prices_for_prompt(const ModelFacts& facts, int64_t prompt_tokens) {
    TokenPrices p = facts.prices;
    if (facts.long_prompt.above > 0 && prompt_tokens > facts.long_prompt.above) {
        p.input *= facts.long_prompt.input_factor;
        p.cache_read *= facts.long_prompt.input_factor;
        p.cache_write *= facts.long_prompt.input_factor;
        p.output *= facts.long_prompt.output_factor;
    }
    return p;
}

void remember_reported_model(std::string_view provider, std::string_view model, ReportedModel report) {
    std::lock_guard<std::mutex> lk(g_mf_reported_mu);
    g_mf_reported[mf_reported_key(provider, model)] = std::move(report);
}

std::optional<ReportedModel> reported_model(std::string_view provider, std::string_view model) {
    std::lock_guard<std::mutex> lk(g_mf_reported_mu);
    auto it = g_mf_reported.find(mf_reported_key(provider, model));
    if (it == g_mf_reported.end()) return std::nullopt;
    return it->second;
}

void forget_reported_models() {
    std::lock_guard<std::mutex> lk(g_mf_reported_mu);
    g_mf_reported.clear();
}

const RetiredModel* retired_model(std::string_view model, std::string_view today) {
    const std::string name = mf_bare_name(model);
    for (const RetiredModel& r : kMfRetired) {
        if (r.id == name) return r.date <= today ? &r : nullptr;
    }
    return nullptr;
}

std::vector<std::string> similar_models(std::string_view provider, ModelFamily family, std::string_view model,
                                        std::string_view today) {
    std::vector<std::string> known;
    {
        const std::string start = mf_reported_key(provider, "");
        std::lock_guard<std::mutex> lk(g_mf_reported_mu);
        for (auto it = g_mf_reported.lower_bound(start); it != g_mf_reported.end() && it->first.starts_with(start); ++it) {
            known.push_back(it->first.substr(start.size()));
        }
    }
    if (known.empty() && family != ModelFamily::Other) {
        for (const MfRow& row : kMfModels) {
            if (model_family(row.id) == family && !retired_model(row.id, today)) known.emplace_back(row.id);
        }
    }

    // "Opus 5.6" is the same to a user as "opus-5-6".
    const auto bare = [](std::string_view name) {
        std::string out = mf_bare_name(name);
        std::erase_if(out, [](unsigned char c) { return !std::isalnum(c); });
        return out;
    };
    const std::string wanted = bare(model);
    if (wanted.size() < 3) return {};
    std::vector<std::pair<size_t, std::string>> found;  // with the number of typos
    for (const std::string& name : known) {
        if (name == model) continue;  // the one that the provider has just refused
        const std::string other = bare(name);
        const size_t typos = wanted.starts_with(other) ? 0 : count_typos(wanted, other, true);
        if (typos <= wanted.size() / 4) found.emplace_back(typos, name);
    }
    std::stable_sort(found.begin(), found.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    std::vector<std::string> out;
    for (size_t i = 0; i < found.size() && i < 3; ++i) out.push_back(std::move(found[i].second));
    return out;
}

}  // namespace proteus
