# BNQQ Binary Lab

Offline PE inspection for game-engineering research. The tool reads a Windows executable as data and reports its architecture, entry-point RVA, image base, section sizes and Shannon entropy.

It is deliberately read-only. It does not inject code, attach to a process, bypass anti-cheat, or modify an executable.

## Build

```powershell
cmake -S . -B build
cmake --build build --config Release
```

## Use

```powershell
.\build\Release\bnqq-pe-inspect.exe .\samples\sample.exe
.\build\Release\bnqq-pe-inspect.exe .\samples\sample.exe --json
```

Entropy is a triage signal. A high value can indicate compression or packing, but it is not proof of protection. The report is useful for documenting hypotheses before opening a file in a debugger or disassembler.

The source was reviewed locally. The current Windows workstation did not have CMake or a C++ compiler available in PATH, so a binary build is not claimed by this commit. The CMake project is ready for a Visual Studio or CI runner.

The report fields are described in [docs/report-schema.md](docs/report-schema.md). The repository also includes a PowerShell smoke check for the project layout and parser entry points.

## Scope

The first version focuses on the PE headers and section table. Planned extensions include import-directory decoding, overlay detection, reproducible JSON schemas and comparison of two builds.
