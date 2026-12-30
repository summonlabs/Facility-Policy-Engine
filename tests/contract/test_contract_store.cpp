// What the README promises about the store: recovery resurrects no authority,
// one writer publishes, and nothing starts empty over durable state.

#include "contract_common.hpp"

#include "fpe/digest.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

using namespace contract;
namespace fs = std::filesystem;

namespace {

StoreAnchor anchor_of(const StoreReader& reader) {
  const StoreHead head = reader.head();
  StoreAnchor anchor;
  anchor.store_id = head.store_id;
  anchor.generation = head.generation;
  anchor.sequence = head.sequence;
  anchor.manifest_digest = head.manifest_digest;
  return anchor;
}

void flip_last_byte(const fs::path& path) {
  std::string bytes = read_bytes(path);
  bytes.back() = static_cast<char>(bytes.back() ^ 1);
  write_bytes(path, bytes);
}

/// Seals a manifest again after \p bytes was changed on purpose.
void seal(std::string& bytes) {
  const std::uint32_t checksum = crc32(std::string_view(bytes).substr(0, 148));
  for (std::size_t i = 0; i < 4; ++i) {
    bytes[148 + i] = static_cast<char>((checksum >> (8 * i)) & 0xFFu);
  }
  const Digest256 digest = Digest256::of(std::string_view(bytes).substr(0, 152));
  bytes.replace(152, 32, reinterpret_cast<const char*>(digest.data()), 32);
}

std::size_t entries(const fs::path& directory) {
  std::size_t count = 0;
  for (const auto& entry : fs::directory_iterator(directory)) {
    (void)entry;
    ++count;
  }
  return count;
}

}  // namespace

FPE_TEST(recovery_goes_past_every_epoch_the_store_had) {
  const Store store("contract-epoch");
  store.publish();
  // Each writer that opens the store is an incarnation of its own.
  for (int i = 0; i < 4; ++i) {
    (void)store.writer();
  }
  const Epoch before = store.reader().head().control_epoch;
  auto runtime = must(PolicyRuntime::open(store.root(), Limits::defaults()), "open");
  const InputSet inputs = must(inputs_from_json(input_document("")), "inputs");
  const DecisionArtifact decision = must(runtime.decide(inputs, EvaluationOptions{}), "decide");
  {
    StoreWriter writer = store.writer();
    must_do(writer.recover_to(Generation::from_raw(1)), "recover");
    FPE_CHECK(writer.head().control_epoch > before);
  }
  (void)must(runtime.reload(), "reload");
  FPE_CHECK_EQ(std::string(fence_status_name(must(runtime.fence(decision), "fence").status)), std::string("stale-epoch"));
}

FPE_TEST(a_damaged_record_does_not_block_the_recovery_of_another) {
  const Store store("contract-damaged");
  store.publish(2);
  flip_last_byte(store.record(2));
  StoreWriter writer = store.writer();
  expect_refusal(writer.publish(simple_policy()), ErrorCode::CorruptManifest, "a publication before the recovery");
  must_do(writer.recover_to(Generation::from_raw(1)), "recover generation 1");
  FPE_CHECK_EQ(must(writer.publish(simple_policy("policy.next")), "publish").raw(), std::uint64_t{2});
}

FPE_TEST(a_record_of_another_store_is_not_recovered) {
  const Store store("contract-own");
  const Store other("contract-other");
  store.publish();
  other.publish();
  write_bytes(store.record(1), read_bytes(other.record(1)));
  StoreWriter writer = store.writer();
  expect_code(writer.recover_to(Generation::from_raw(1)), ErrorCode::CorruptManifest, "a record of another store");
}

FPE_TEST(a_closed_writer_publishes_nothing) {
  const Store store("contract-closed");
  store.publish();
  StoreWriter writer = store.writer();
  writer.close();
  expect_refusal(writer.publish(simple_policy()), ErrorCode::InvalidState, "publish after close");
  expect_code(writer.raise_floor(Generation::from_raw(1)), ErrorCode::InvalidState, "raise_floor after close");
  expect_code(writer.recover_to(Generation::from_raw(1)), ErrorCode::InvalidState, "recover_to after close");
  FPE_CHECK_EQ(store.reader().head().generation.raw(), std::uint64_t{1});
}

FPE_TEST(a_store_is_not_created_over_published_generations) {
  const Store store("contract-over");
  store.publish();
  const std::string record = read_bytes(store.record(1));
  fs::remove(store.manifest());
  expect_refusal(create_store(store.root(), Limits::defaults()), ErrorCode::StoreNotEmpty, "create over records");
  FPE_CHECK(!fs::exists(store.manifest()));
  FPE_CHECK(read_bytes(store.record(1)) == record);
}

FPE_TEST(a_directory_without_a_store_is_left_alone) {
  const TempDirectory directory = must(TempDirectory::create("contract-foreign"), "directory");
  expect_refusal(open_writer(directory.path(), Limits::defaults()), ErrorCode::NotFound, "a writer without a store");
  FPE_CHECK_EQ(entries(directory.path()), std::size_t{0});
}

#ifdef _WIN32
FPE_TEST(a_manifest_in_use_needs_no_recovery) {
  const Store store("contract-in-use");
  store.publish();
  const HANDLE scanner = ::CreateFileW(store.manifest().c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                                       FILE_ATTRIBUTE_NORMAL, nullptr);
  FPE_REQUIRE(scanner != INVALID_HANDLE_VALUE);
  const auto opened = open_writer(store.root(), Limits::defaults());
  ::CloseHandle(scanner);
  expect_refusal(opened, ErrorCode::LockHeld, "a writer while another program reads the manifest");
}
#endif

FPE_TEST(a_newer_format_is_not_recovered) {
  const Store store("contract-newer");
  store.publish();
  std::string bytes = read_bytes(store.manifest());
  bytes[8] = 2;
  seal(bytes);
  write_bytes(store.manifest(), bytes);
  expect_refusal(open_writer(store.root(), Limits::defaults()), ErrorCode::UnsupportedVersion, "a store of format 2");
  // A damaged version field is damage, which the operator may recover from.
  bytes[8] = 3;
  write_bytes(store.manifest(), bytes);
  FPE_CHECK(open_writer(store.root(), Limits::defaults()).has_value());
}

FPE_TEST(what_is_published_can_be_read) {
  Limits limits = Limits::defaults();
  limits.max_imports = 3;
  limits.max_import_depth = 2;
  // Three bundles that import three each: no bundle breaks a bound, the set of
  // thirteen is more than a reader of these limits takes.
  PolicySet set(limits);
  std::string middle_imports;
  for (int i = 0; i < 3; ++i) {
    std::string imports;
    for (int k = 0; k < 3; ++k) {
      const std::string id = "leaf" + std::to_string(i) + std::to_string(k);
      (void)must(set.add(id, bundle_text(id, "")), id);
      imports += (k == 0 ? "" : ",") + import_text(id);
    }
    const std::string id = "middle" + std::to_string(i);
    (void)must(set.add(id, bundle_text(id, "\"imports\":[" + imports + "]")), id);
    middle_imports += (i == 0 ? "" : ",") + import_text(id);
  }
  const auto root = must(set.add("root", bundle_text("root", "\"imports\":[" + middle_imports + "]")), "root");
  const Store store("contract-readable");
  store.publish();
  {
    StoreWriter writer = must(open_writer(store.root(), limits), "open the writer");
    expect_refusal(writer.publish(*root), ErrorCode::LimitExceeded, "a set nobody could read");
  }
  StoreReader reader = must(open_reader(store.root(), limits), "read");
  FPE_CHECK_EQ(reader.head().generation.raw(), std::uint64_t{1});
  FPE_CHECK(reader.policy().has_value());
}

FPE_TEST(the_next_publication_clears_abandoned_staging) {
  const Store store("contract-staging");
  store.publish();
  const fs::path manifest = store.root() / "MANIFEST.bin.tmp-manifest-1-1";
  const fs::path record = store.root() / "gen" / "0000000000000002.fpg.tmp-generation-1-2";
  const fs::path foreign = store.root() / "notes.tmp-manifest-1-1";
  for (const fs::path& path : {manifest, record, foreign}) {
    write_bytes(path, "left behind");
  }
  store.publish();
  FPE_CHECK(!fs::exists(manifest));
  FPE_CHECK(!fs::exists(record));
  FPE_CHECK(fs::exists(foreign));
}

FPE_TEST(an_anchor_holds_while_the_store_goes_forward) {
  const Store store("contract-anchor");
  store.publish(2);
  const StoreAnchor anchor = anchor_of(store.reader());
  const std::string anchored = read_bytes(store.manifest());
  (void)store.writer();
  {
    StoreWriter writer = store.writer();
    must_do(writer.raise_floor(Generation::from_raw(1)), "raise the floor");
  }
  must_do(check_anchor(store.reader(), anchor), "the anchor after two more writers");
  // The other way round the store went back to an earlier incarnation.
  const StoreAnchor later = anchor_of(store.reader());
  write_bytes(store.manifest(), anchored);
  expect_code(check_anchor(store.reader(), later), ErrorCode::DigestBindingMismatch, "an earlier incarnation");
}

FPE_TEST(records_below_the_floor_may_be_removed) {
  const Store store("contract-floor");
  store.publish(4);
  must_do(store.writer().raise_floor(Generation::from_raw(3)), "raise the floor");
  fs::remove(store.record(1));
  fs::remove(store.record(2));
  std::vector<GenerationInfo> history;
  must_do(store.reader().verify_history(100, history), "verify");
  FPE_CHECK_EQ(history.size(), std::size_t{2});
  fs::remove(store.record(3));
  FPE_CHECK(!store.reader().verify_history(100, history).ok());
}

FPE_TEST(names_in_any_script_are_accepted) {
  const TempDirectory directory = must(TempDirectory::create("contract-names"), "directory");
  const fs::path root = directory.path() / fs::path(u8"\u043f\u043e\u043b\u0438\u0442\u0438\u043a\u0430-\u65e5\u672c");
  (void)must(create_store(root, Limits::defaults()), "create");
  write_bytes(root / "gen" / fs::path(u8"\u0437\u0430\u043c\u0435\u0442\u043a\u0430.txt"), "a note");
  {
    StoreWriter writer = must(open_writer(root, Limits::defaults()), "open the writer");
    (void)must(writer.publish(simple_policy()), "publish");
    must_do(writer.recover_to(Generation::from_raw(1)), "recover");
  }
  FPE_CHECK(must(open_reader(root, Limits::defaults()), "read").has_policy());
}
