#ifndef FPE_TESTS_CONTRACT_COMMON_HPP
#define FPE_TESTS_CONTRACT_COMMON_HPP

// Small steps the contract programs share.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "fixtures.hpp"
#include "fpe/decision.hpp"
#include "fpe/engine.hpp"
#include "fpe/runtime.hpp"
#include "fpe/store.hpp"
#include "test_support.hpp"

namespace contract {

using namespace fpe;
using namespace fpe::test;

/// The value, or the end of the case with the refusal as its reason.
template <class T>
T must(Result<T> result, const std::string& what) {
  if (!result.has_value()) {
    throw AssertionFailure(what + ": " + result.status().to_string());
  }
  return std::move(result).value();
}

inline void must_do(const Status& status, const std::string& what) {
  if (!status.ok()) {
    throw AssertionFailure(what + ": " + status.to_string());
  }
}

inline void expect_code(const Status& status, ErrorCode wanted, const std::string& what) {
  if (status.code() != wanted) {
    record_failure(what + ": " + status.to_string() + ", expected " + std::string(error_code_name(wanted)), __FILE__,
                   __LINE__);
  }
}

template <class T>
void expect_refusal(const Result<T>& result, ErrorCode wanted, const std::string& what) {
  expect_code(result.has_value() ? Status::success() : result.status(), wanted, what);
}

/// A bundle document: \p body holds the members after the revision.
inline std::string bundle_text(const std::string& id, const std::string& body) {
  return "{\"schema\":1,\"bundle\":\"" + id + "\",\"revision\":1" + (body.empty() ? "" : "," + body) + "}";
}

inline std::string rule_text(const std::string& id, int priority, const std::string& effect, const std::string& more) {
  return "{\"id\":\"" + id + "\",\"priority\":" + std::to_string(priority) + ",\"effect\":\"" + effect +
         "\",\"reason\":\"" + id + "\"" + (more.empty() ? "" : "," + more) + "}";
}

inline std::string test_text(const std::string& fact, const std::string& op, const std::string& operands = {}) {
  return "{\"test\":{\"fact\":\"" + fact + "\",\"op\":\"" + op + "\"" +
         (operands.empty() ? "" : ",\"operands\":[" + operands + "]") + "}}";
}

/// A bundle whose only rule allows whatever happens.
inline CanonicalBundle simple_policy(const std::string& id = "policy.simple") {
  return must(compile_json(bundle_text(id, "\"rules\":[" + rule_text("allow.all", 1, "allow", "") + "]")), "compile");
}

/// Compiles the documents with their imports; "@id" in a document stands for
/// the digest of that bundle, which must come before it.
class PolicySet {
 public:
  explicit PolicySet(Limits limits = Limits::defaults()) : limits_(limits), compiler_(limits) {}

  Result<std::shared_ptr<const CanonicalBundle>> add(const std::string& id, std::string text) {
    for (const auto& known : digests_) {
      const std::string mark = "@" + known.first + "\"";
      for (std::size_t at = text.find(mark); at != std::string::npos; at = text.find(mark)) {
        text.replace(at, mark.size() - 1, known.second);
      }
    }
    must_do(compiler_.provide(must(parse_bundle(text, limits_), "parse " + id)), "provide " + id);
    auto compiled = compiler_.compile(must(BundleId::parse(id, 256), "id"));
    if (compiled.has_value()) {
      digests_.emplace_back(id, compiled.value()->digest().to_hex());
    }
    return compiled;
  }

 private:
  Limits limits_;
  BundleCompiler compiler_;
  std::vector<std::pair<std::string, std::string>> digests_;
};

inline std::string import_text(const std::string& id) { return "{\"bundle\":\"" + id + "\",\"digest\":\"@" + id + "\"}"; }

inline DecisionArtifact decide(const CanonicalBundle& bundle, const std::string& facts,
                               EvaluationOptions options = EvaluationOptions{}) {
  const InputSet inputs = must(inputs_from_json(input_document(facts)), "inputs");
  return must(evaluate(bundle, inputs, options), "evaluate");
}

inline std::string outcome_of(const DecisionArtifact& artifact) { return std::string(outcome_name(artifact.outcome)); }

inline std::string asserted_by(const std::string& authority) {
  return "\"authority\":\"" + authority + "\",\"generation\":1,\"evidence\":\"" + std::string(64, '1') + "\"";
}

/// A store with one published generation, closed again.
struct Store {
  explicit Store(std::string_view tag) : directory(must(TempDirectory::create(tag), "directory")) {
    must(create_store(root(), Limits::defaults()), "create");
  }

  const std::filesystem::path& root() const { return directory.path(); }
  std::filesystem::path manifest() const { return root() / "MANIFEST.bin"; }
  std::filesystem::path record(int generation) const {
    const std::string number = std::to_string(generation);
    return root() / "gen" / (std::string(16 - number.size(), '0') + number + ".fpg");
  }
  StoreWriter writer() const { return must(open_writer(root(), Limits::defaults()), "open the writer"); }
  StoreReader reader() const { return must(open_reader(root(), Limits::defaults()), "open a reader"); }
  void publish(int count = 1) const {
    StoreWriter open = writer();
    for (int i = 0; i < count; ++i) {
      (void)must(open.publish(simple_policy()), "publish");
    }
  }

  TempDirectory directory;
};

inline std::string read_bytes(const std::filesystem::path& path) {
  std::ifstream stream(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
}

inline void write_bytes(const std::filesystem::path& path, const std::string& bytes) {
  std::ofstream(path, std::ios::binary | std::ios::trunc).write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

}  // namespace contract

#endif  // FPE_TESTS_CONTRACT_COMMON_HPP
