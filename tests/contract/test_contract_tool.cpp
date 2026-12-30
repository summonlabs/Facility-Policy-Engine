// What the README promises about the command line tool.

#include "contract_common.hpp"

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

namespace {

/// Runs the tool; fails when it ends otherwise or does not say \p words.
std::string run(int code, const std::vector<std::string>& arguments, const std::filesystem::path& log,
                const std::string& words = {}) {
  const ProcessResult result = must(run_process(cli_executable_path(), arguments, log), "start the tool");
  if (result.exit_code != code || result.output.find(words) == std::string::npos) {
    std::string line = "fpe";
    for (const std::string& argument : arguments) {
      line += " " + argument;
    }
    record_failure(line + ": exit " + std::to_string(result.exit_code) + ", expected " + std::to_string(code) + " and '" +
                       words + "'\n" + result.output.substr(0, 500),
                   __FILE__, __LINE__);
  }
  return result.output;
}

struct Scenario {
  explicit Scenario(std::string_view tag) : store(tag), root(path_text(store.root())), log(store.root() / "tool.log") {
    store.publish(2);
    facts = file("facts.json", input_document("{\"key\":\"load\",\"type\":\"integer\",\"state\":\"observed\",\"value\":1}"));
  }

  std::string file(const std::string& name, const std::string& text) const {
    write_bytes(store.root() / name, text);
    return path_text(store.root() / name);
  }

  Store store;
  std::string root;
  std::filesystem::path log;
  std::string facts;
};

}  // namespace

FPE_TEST(an_option_nobody_reads_is_refused) {
  const Scenario on("contract-option");
  (void)run(1, {"eval", on.root, "--input", on.facts, "--asof", "5"}, on.log, "--asof");
  (void)run(1, {"eval", on.root, "--input", on.facts, "--strict"}, on.log, "--strict");
  (void)run(1, {"store", "show", on.root, "--history", "1"}, on.log, "--history");
  (void)run(0, {"eval", on.root, "--input", on.facts, "--as-of", "5"}, on.log, "allow");
}

FPE_TEST(an_option_without_its_value_is_refused) {
  const Scenario on("contract-value");
  (void)run(1, {"store", "verify", on.root, "--anchor"}, on.log, "--anchor");
  (void)run(1, {"store", "verify", on.root, "--anchor", "--json"}, on.log, "--anchor");
  (void)run(1, {"eval", on.root, "--input", on.facts, "--as-of", ""}, on.log, "--as-of");
}

FPE_TEST(an_option_is_given_once) {
  const Scenario on("contract-once");
  (void)run(1, {"eval", on.root, "--input", on.facts, "--as-of", "5", "--as-of", "6"}, on.log, "more than once");
}

FPE_TEST(a_number_is_a_number_and_nothing_else) {
  const Scenario on("contract-number");
  (void)run(1, {"store", "floor", on.root, "--generation", "1x"}, on.log, "--generation");
  (void)run(1, {"store", "floor", on.root, "--generation", "-18446744073709551615"}, on.log, "--generation");
  (void)run(1, {"eval", on.root, "--input", on.facts, "--as-of", "7 days"}, on.log, "--as-of");
  (void)run(1, {"store", "verify", on.root, "--history", "4294967297"}, on.log, "--history");
  (void)run(0, {"eval", on.root, "--input", on.facts, "--as-of", "-5"}, on.log, "allow");
}

FPE_TEST(json_output_is_json_alone) {
  const Store store("contract-json");
  const std::string output = run(0, {"store", "show", path_text(store.root()), "--json"}, store.root() / "tool.log");
  FPE_CHECK(parse_json(output, Limits::defaults()).has_value());
}

#ifdef _WIN32
FPE_TEST(an_answer_that_could_not_be_written_is_a_failure) {
  const TempDirectory root = must(TempDirectory::create("contract-output"), "directory");
  const std::filesystem::path sink = root.path() / "output.txt";
  write_bytes(sink, "x");
  SECURITY_ATTRIBUTES inherit{};
  inherit.nLength = sizeof(inherit);
  inherit.bInheritHandle = TRUE;
  // Opened for reading only, so nothing can be written to it.
  const HANDLE out = ::CreateFileW(sink.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &inherit, OPEN_EXISTING,
                                   FILE_ATTRIBUTE_NORMAL, nullptr);
  FPE_REQUIRE(out != INVALID_HANDLE_VALUE);
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  startup.dwFlags = STARTF_USESTDHANDLES;
  startup.hStdOutput = out;
  startup.hStdError = out;
  PROCESS_INFORMATION process{};
  std::wstring line = L"\"" + cli_executable_path().wstring() + L"\" version";
  const BOOL started = ::CreateProcessW(nullptr, line.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr,
                                        &startup, &process);
  DWORD code = 0;
  if (started != FALSE) {
    ::WaitForSingleObject(process.hProcess, INFINITE);
    ::GetExitCodeProcess(process.hProcess, &code);
    ::CloseHandle(process.hThread);
    ::CloseHandle(process.hProcess);
  }
  ::CloseHandle(out);
  FPE_REQUIRE(started != FALSE);
  FPE_CHECK_EQ(static_cast<int>(code), 1);
}
#endif
