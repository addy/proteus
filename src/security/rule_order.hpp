#pragma once

#include "security/permissions.hpp"

#include <optional>
#include <vector>

namespace proteus {

// What the rules say about something. No effect means that none of them says anything.
template <class Rule>
struct RuleAnswer {
    std::optional<PermissionEffect> effect{};
    const Rule* rule = nullptr;  // that forbids it, or wants a question
    bool locked = false;         // a question that no other rule and no mode answers
};

template <class Rule, class Matches>
const Rule* first_rule(const std::vector<Rule>& rules, PermissionEffect effect, const Matches& matches) {
    for (const Rule& rule : rules) {
        if (rule.effect == effect && matches(rule)) return &rule;
    }
    return nullptr;
}

// The order in which rules count, for a call as well as for a file that a search finds. `about` stands for either:
//     matches(rule)        whether the rule is about it
//     refused()            whether something else than a rule forbids it
//     allowed(rules)       whether one of the rules allows it
//     allowed_by_user()    the same for the user's own rules and answers
//     needs_question()     whether it needs a question if the user hasn't allowed it
template <class Rule, class About>
RuleAnswer<Rule> answer_of_rules(const std::vector<Rule>& locked, const std::vector<Rule>& rules, const About& about) {
    using E = PermissionEffect;
    const auto matches = [&](const Rule& rule) { return about.matches(rule); };

    // 0. Locked Apparatus policy rules & read_only enforcement can NEVER be overridden.
    if (const Rule* rule = first_rule(locked, E::Deny, matches)) return {E::Deny, rule};
    if (about.refused()) return {E::Deny};
    // 1. Explicit Deny always wins.
    if (const Rule* rule = first_rule(rules, E::Deny, matches)) return {E::Deny, rule};
    // 1b. Locked Ask beats non-locked Allow rules (cannot be silenced by SQLite/user config/yolo).
    if (const Rule* rule = first_rule(locked, E::Ask, matches)) return {E::Ask, rule, true};
    // 1c. Locked Allow rules grant access without prompting.
    if (about.allowed(locked)) return {E::Allow};
    // 2. Explicit Ask overrides general defaults (e.g. sensitive paths like .env / .ssh)
    //    unless a user/session/config Allow rule explicitly approved this exact tool/target.
    if (about.allowed_by_user()) return {E::Allow};
    if (about.needs_question()) return {E::Ask};
    if (const Rule* rule = first_rule(rules, E::Ask, matches)) return {E::Ask, rule};
    if (about.allowed(rules)) return {E::Allow};
    return {};
}

// A search for text shows what is in the files. So the rules for reading them count, too, except that a question is
// answered if the user has allowed either the search or the reading.
template <class Rule>
RuleAnswer<Rule> search_and_read(const RuleAnswer<Rule>& search, const RuleAnswer<Rule>& read) {
    if (search.effect == PermissionEffect::Deny || !read.rule) return search;
    if (read.effect == PermissionEffect::Deny) return read;
    return search.locked || (search.effect && !read.locked) ? search : read;
}

}  // namespace proteus
