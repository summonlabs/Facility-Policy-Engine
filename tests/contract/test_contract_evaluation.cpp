// What the README promises about a decision: unknown stays unknown, a refusal
// names its rules, and a grant needs every required fact from its owner.

#include "contract_common.hpp"

using namespace contract;

namespace {

const std::string kLoad = "\"facts\":[{\"key\":\"load\",\"type\":\"integer\"}]";

CanonicalBundle one_rule(const std::string& more, const std::string& effect = "allow",
                         const std::string& facts = kLoad) {
  return must(compile_json(bundle_text("policy.one", facts + ",\"rules\":[" + rule_text("rule", 10, effect, more) + "]")),
              "compile");
}

bool explains(const DecisionArtifact& artifact, const std::string& words) {
  for (const std::string& line : artifact.explanation) {
    if (line.find(words) != std::string::npos) {
      return true;
    }
  }
  return false;
}

}  // namespace

FPE_TEST(a_claim_of_another_type_says_nothing_about_the_fact) {
  for (const char* op : {"is-stale", "is-missing", "is-unknown", "exists", "not-exists"}) {
    const CanonicalBundle bundle = one_rule("\"when\":" + test_text("load", op));
    for (const char* state : {"stale", "missing", "unknown"}) {
      const DecisionArtifact artifact = decide(bundle, stateless_fact("load", "symbol", state));
      if (artifact.outcome != Outcome::Unknown) {
        record_failure(std::string(op) + " of a " + state + " symbol: " + outcome_of(artifact), __FILE__, __LINE__);
      }
    }
  }
}

FPE_TEST(an_unknown_fact_is_named_by_the_rule_it_stopped) {
  const CanonicalBundle bundle = one_rule("\"when\":" + test_text("load", "exists"));
  const DecisionArtifact artifact = decide(bundle, stateless_fact("load", "integer", "unknown"));
  FPE_CHECK_EQ(outcome_of(artifact), std::string("unknown"));
  FPE_REQUIRE(artifact.rules.size() == 1);
  FPE_REQUIRE(artifact.rules.front().unresolved.size() == 1);
  FPE_CHECK_EQ(artifact.rules.front().unresolved.front().str(), std::string("load"));
}

FPE_TEST(a_fact_counts_only_from_the_authority_that_owns_it) {
  const std::string facts = "\"facts\":[{\"key\":\"load\",\"type\":\"integer\",\"authority\":\"capacity\"}]";
  const CanonicalBundle bundle = one_rule("\"when\":" + test_text("load", "less-than", "5"), "allow", facts);
  const std::string claim = "{\"key\":\"load\",\"type\":\"integer\",\"state\":\"observed\",\"value\":1,";
  FPE_CHECK_EQ(outcome_of(decide(bundle, claim + asserted_by("capacity") + "}")), std::string("allow"));
  const DecisionArtifact foreign = decide(bundle, claim + asserted_by("tenant") + "}");
  FPE_CHECK_EQ(outcome_of(foreign), std::string("unknown"));
  FPE_CHECK(explains(foreign, "asserted by authority 'tenant'"));
}

FPE_TEST(an_imported_requirement_stops_a_grant) {
  PolicySet set;
  (void)must(set.add("base", bundle_text("base", "\"facts\":[{\"key\":\"zone.safe\",\"type\":\"boolean\",\"required\":true}]")),
             "compile base");
  const auto root = must(set.add("root", bundle_text("root", "\"imports\":[" + import_text("base") + "],\"rules\":[" +
                                                                 rule_text("allow.all", 1, "allow", "") + "]")),
                         "compile root");
  const DecisionArtifact artifact = decide(*root, "");
  FPE_CHECK_EQ(outcome_of(artifact), std::string("unknown"));
  FPE_CHECK_EQ(artifact.unresolved_requirements.size(), std::size_t{1});
  FPE_CHECK_EQ(outcome_of(decide(*root, "{\"key\":\"zone.safe\",\"type\":\"boolean\",\"state\":\"observed\",\"value\":true}")),
               std::string("allow"));
}

FPE_TEST(a_missing_requirement_does_not_lift_the_default_refusal) {
  const CanonicalBundle bundle = must(
      compile_json(bundle_text("policy.default", "\"default_outcome\":\"refuse\",\"facts\":[{\"key\":\"load\",\"type\":"
                                                 "\"integer\",\"required\":true}]")),
      "compile");
  FPE_CHECK_EQ(outcome_of(decide(bundle, observed_integer("load", 1))), std::string("refuse"));
  FPE_CHECK_EQ(outcome_of(decide(bundle, "")), std::string("refuse"));
}

FPE_TEST(a_rule_that_refuses_the_unknown_is_a_refusing_rule) {
  const CanonicalBundle bundle = one_rule("\"on_unknown\":\"refuse\",\"prerequisites\":[\"load\"]");
  const DecisionArtifact artifact = decide(bundle, "");
  FPE_CHECK_EQ(outcome_of(artifact), std::string("refuse"));
  FPE_CHECK_EQ(artifact.refused_rules.size(), std::size_t{1});
  FPE_CHECK(artifact.allowed_rules.empty());
}

FPE_TEST(a_deferral_names_the_band_that_decided_it) {
  const DecisionArtifact artifact = decide(one_rule("", "defer"), "");
  FPE_CHECK_EQ(outcome_of(artifact), std::string("defer"));
  FPE_REQUIRE(artifact.deciding_priority.has_value());
  FPE_CHECK_EQ(artifact.deciding_priority->raw(), std::int32_t{10});
  FPE_CHECK(explains(artifact, "outcome defer decided at priority 10"));
}

FPE_TEST(a_chain_of_named_predicates_is_evaluated_whole) {
  // Each predicate refers to the next one; none is deeper than two levels.
  std::string predicates;
  for (int i = 0; i < 40; ++i) {
    predicates += "{\"id\":\"p" + std::to_string(i) + "\",\"body\":{\"all\":[" +
                  (i == 39 ? test_text("load", "equals", "1") : "{\"named\":\"p" + std::to_string(i + 1) + "\"}") + "]}},";
  }
  predicates.pop_back();
  const CanonicalBundle bundle =
      one_rule("\"when\":{\"named\":\"p0\"}", "refuse", kLoad + ",\"predicates\":[" + predicates + "]");
  FPE_CHECK_EQ(outcome_of(decide(bundle, observed_integer("load", 1))), std::string("refuse"));
}

FPE_TEST(a_condition_beyond_the_evaluation_bound_gives_no_decision) {
  const CanonicalBundle bundle = one_rule("\"when\":{\"not\":{\"not\":{\"not\":" + test_text("load", "equals", "1") + "}}}");
  const InputSet inputs = must(inputs_from_json(input_document(observed_integer("load", 2))), "inputs");
  EvaluationOptions options;
  options.limits.max_condition_depth = 3;
  expect_refusal(evaluate(bundle, inputs, options), ErrorCode::EvaluationLimitReached, "a condition of four levels");
  options.limits.max_condition_depth = 4;
  FPE_CHECK(evaluate(bundle, inputs, options).has_value());
}

FPE_TEST(a_lower_text_bound_is_honoured) {
  EvaluationOptions options;
  options.limits.max_text_bytes = 16;
  const CanonicalBundle bundle = one_rule("\"prerequisites\":[\"load\"]");
  const DecisionArtifact artifact = decide(bundle, "", options);
  FPE_CHECK_EQ(outcome_of(artifact), std::string("unknown"));
  FPE_REQUIRE(artifact.rules.size() == 1);
  FPE_CHECK(artifact.rules.front().detail.str().find("prerequisite") != std::string::npos);
  // A line that was cut is a truncated explanation.
  FPE_CHECK(artifact.explanation_truncated);
}

FPE_TEST(an_import_graph_is_bounded_in_depth) {
  PolicySet set;
  (void)must(set.add("b0", bundle_text("b0", "")), "compile b0");
  const Limits limits = Limits::defaults();
  for (std::uint32_t depth = 1; depth <= limits.max_import_depth + 1; ++depth) {
    const std::string id = "b" + std::to_string(depth);
    const auto compiled = set.add(id, bundle_text(id, "\"imports\":[" + import_text("b" + std::to_string(depth - 1)) + "]"));
    if (depth <= limits.max_import_depth) {
      FPE_CHECK(compiled.has_value());
    } else {
      expect_refusal(compiled, ErrorCode::LimitExceeded, "a chain of " + std::to_string(depth) + " imports");
    }
  }
}

FPE_TEST(one_bundle_identity_has_one_content) {
  const auto shared = [](CanonicalBundle bundle) { return std::make_shared<const CanonicalBundle>(std::move(bundle)); };
  const Limits limits = Limits::defaults();
  const auto first = shared(must(compile_json(bundle_text("base", "\"description\":\"first\"")), "first"));
  const auto second = shared(must(compile_json(bundle_text("base", "\"description\":\"second\"")), "second"));
  const std::string importing = "\"imports\":[{\"bundle\":\"base\",\"digest\":\"";
  const auto middle = shared(must(
      canonicalize_bundle(must(parse_bundle(bundle_text("middle", importing + second->digest().to_hex() + "\"}]")), "parse"),
                          {second}, limits),
      "middle"));
  const std::string root = importing + first->digest().to_hex() + "\"},{\"bundle\":\"middle\",\"digest\":\"" +
                           middle->digest().to_hex() + "\"}]";
  expect_refusal(canonicalize_bundle(must(parse_bundle(bundle_text("root", root)), "parse"), {first, middle}, limits),
                 ErrorCode::ImportConflict, "a set with two contents of one bundle");
}
