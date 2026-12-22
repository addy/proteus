#pragma once

#include "core/typos.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// What Proteus knows about each model: limits, effort levels, prices and the settings it accepts.
// Everything comes from one table in model_facts.cpp, which names its sources. Limits that a
// provider reports through its own API replace those of the table, and what the user configures
// replaces both (see AgentLoop::model).

namespace proteus {

// How much a model thinks before it answers, from least to most.
enum class Effort : uint8_t { Off, Minimal, Low, Medium, High, XHigh, Max };

std::optional<Effort> parse_effort(std::string_view name);
const char* effort_name(Effort effort);
// What a user can choose: these levels, and "default" or "none" for the model's own.
const Choices& effort_choices();

constexpr uint8_t effort_bit(Effort effort) { return static_cast<uint8_t>(1u << static_cast<unsigned>(effort)); }

enum class ModelFamily : uint8_t { Other, Claude, OpenAI, Gemini };

// The family by name alone, so also for models that aren't in the table.
ModelFamily model_family(std::string_view model);

enum class ThinkingControl : uint8_t {
    None,      // the model has no such setting
    Level,     // an effort level (OpenAI and Gemini)
    Adaptive,  // Claude 4.6 and later: adaptive thinking, and an effort level
    Budget,    // earlier Claude and Gemini models: a number of tokens to think with
};

// Whether a model can use tools in OpenAI's Chat Completions API.
enum class ChatTools : uint8_t { Yes, WithoutReasoning, No };

// US dollars per million tokens. All zero if not known.
struct TokenPrices {
    double input = 0;
    double output = 0;
    double cache_read = 0;
    double cache_write = 0;
};

// Prompts of more than `above` tokens cost more, for the whole request. 0: one price for all.
struct LongPromptPrice {
    int64_t above = 0;
    double input_factor = 1;  // also for cache reads and writes
    double output_factor = 1;
};

// The initial values are what an unknown model gets. They are cautious: a limit that is too low costs
// a little, but one that is too high makes requests fail.
struct ModelFacts {
    bool known = false;
    ModelFamily family = ModelFamily::Other;
    int64_t context_window = 128000;  // prompt and reply together
    int64_t max_prompt = 128000;
    int max_output = 0;               // 0: not known
    int default_output = 16384;       // the limit to send if the user sets none; 0: send no limit
    int64_t room = 128000;            // how long a conversation should get, see model_facts.cpp
    int cache_seconds = 300;          // how long an unused prompt cache lives
    ThinkingControl thinking = ThinkingControl::Level;
    uint8_t efforts = effort_bit(Effort::Low) | effort_bit(Effort::Medium) | effort_bit(Effort::High);
    std::optional<Effort> default_effort;
    ChatTools chat_tools = ChatTools::Yes;
    TokenPrices prices;
    LongPromptPrice long_prompt;

    bool accepts(Effort effort) const { return (efforts & effort_bit(effort)) != 0; }
};

// `provider` is a canonical name such as "anthropic" or "copilot", because a provider can have its own
// limits for a model.
ModelFacts model_facts(std::string_view provider, std::string_view model);

// The level to send for the one the user wants: the highest that the model accepts and that isn't
// above it, or else the lowest it accepts. Nothing if the setting has to be left out.
std::optional<Effort> effort_to_send(const ModelFacts& facts, std::string_view wanted);

// Whether the model thinks before it answers at this effort setting. Thinking counts towards the output limit.
bool will_think(const ModelFacts& facts, std::string_view effort);

// The output limit to send if the user sets none. 0: send no limit.
int default_output_limit(const ModelFacts& facts, std::string_view effort);

TokenPrices prices_for_prompt(const ModelFacts& facts, int64_t prompt_tokens);

// What a provider says about a model in its model list. 0 and empty: not reported.
struct ReportedModel {
    int64_t context_window = 0;
    int64_t max_prompt = 0;
    int max_output = 0;
    std::optional<uint8_t> efforts;
    std::optional<ThinkingControl> thinking;
    std::vector<std::string> endpoints;  // Copilot: the APIs that serve the model
};

void remember_reported_model(std::string_view provider, std::string_view model, ReportedModel report);
std::optional<ReportedModel> reported_model(std::string_view provider, std::string_view model);
void forget_reported_models();

// A model that its provider has shut down, with the replacement that the provider recommends.
struct RetiredModel {
    std::string_view id;
    std::string_view date;  // YYYY-MM-DD
    std::string_view replacement;
};

// Null if the model isn't on the list, or if its date is later than `today` (YYYY-MM-DD).
const RetiredModel* retired_model(std::string_view model, std::string_view today);

// Up to three models with a name like `model`, the most similar one first. They come from the provider's own list if
// that was read, or else from the table, which has the models of `family`. With ModelFamily::Other, only the list counts.
std::vector<std::string> similar_models(std::string_view provider, ModelFamily family, std::string_view model,
                                        std::string_view today);

}  // namespace proteus
