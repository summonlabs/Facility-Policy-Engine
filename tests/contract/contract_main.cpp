// Runs the contract cases: all of them, or the one named with --case.

#include <exception>
#include <filesystem>
#include <iostream>
#include <string>

#include "test_support.hpp"

int main(int argc, char** argv) {
  std::string only;
  for (int i = 1; i < argc; ++i) {
    if (std::string(argv[i]) == "--case" && i + 1 < argc) {
      only = argv[++i];
    }
  }
  fpe::test::set_executable_paths(std::filesystem::path(argv[0]), std::filesystem::path(FPE_CLI_EXECUTABLE_PATH));
  int ran = 0;
  int failed = 0;
  for (const auto& test_case : fpe::test::registry()) {
    if (!only.empty() && test_case.name != only) {
      continue;
    }
    ran += 1;
    fpe::test::reset_case_failures();
    bool passed = true;
    try {
      test_case.body();
    } catch (const std::exception& error) {
      std::cout << "    FAIL " << error.what() << "\n";
      passed = false;
    }
    passed = passed && fpe::test::case_failures() == 0;
    failed += passed ? 0 : 1;
    std::cout << (passed ? "[  OK  ] " : "[ FAIL ] ") << test_case.name << "\n";
  }
  std::cout << ran - failed << "/" << ran << " contract cases passed\n";
  return ran == 0 || failed != 0 ? 1 : 0;
}
