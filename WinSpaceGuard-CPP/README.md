# WinSpaceGuard (C++17) 🛡️

![C++17](https://img.shields.io/badge/C%2B%2B-17-blue.svg)
![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)

A fast, zero-dependency **Windows multi-drive disk analyzer & safe cleaner** written in native **C++17** using Win32 API and an embedded WinSock2 web dashboard.

Unlike blind disk cleaners, **WinSpaceGuard** scans **all connected drives** (`C:`, `D:`, `E:`, etc.), explains **what each directory is** and **what happens if you delete it**, and enforces hard-coded backend protection on critical OS & application folders.

---

## ✨ Key Features

- **Multi-Drive Support:** Automatically detects all fixed & removable drives via `GetLogicalDriveStringsA` & `GetDiskFreeSpaceExA`.
- **Safety-First Knowledge Base:** Every detected folder is classified into 3 strict tiers:
  - 🟢 **SAFE:** Package manager caches (`pip`, `npm-cache`), `%TEMP%`, `C:\Temp`, browser caches, NVIDIA old driver installers, `$RECYCLE.BIN`.
  - 🟡 **CAUTION:** Heavy developer/automation caches (`Arduino15`, `ms-playwright`, `node_modules`, `__pycache__`) — removable if not actively in use.
  - 🔴 **PROTECTED:** Critical system & user program directories (`WinSxS`, `AppData\Local\Programs`, `Windows`, `Program Files`) — **blocked from deletion at the C++ backend level**.
- **Zero External Dependencies:** Pure C++17 STL (`<filesystem>`) + Win32 API + `ws2_32` embedded HTTP UI. Compiles into a single standalone `.exe`.
- **Bilingual UI (EN / RU):** Instant language toggle in the web dashboard.
- **CLI Mode Available:** Run `WinSpaceGuard.exe --scan` for quick terminal diagnostics without launching the web UI.

---

## 🛠️ Build Instructions

### Option 1: CMake (MSVC / MinGW)
```bash
git clone https://github.com/brovzlom361-design/WinSpaceGuard.git
cd WinSpaceGuard
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```
The compiled binary will be at `build/Release/WinSpaceGuard.exe`.

### Option 2: Direct MSVC (`cl.exe`)
```cmd
cl /std:c++17 /O2 /EHsc src\main.cpp ws2_32.lib /Fe:WinSpaceGuard.exe
```

### Option 3: Direct MinGW (`g++`)
```bash
g++ -std=c++17 -O2 src/main.cpp -lws2_32 -o WinSpaceGuard.exe
```

---

## 🚀 Usage

Double-click `WinSpaceGuard.exe` or run from terminal:
```bash
WinSpaceGuard.exe
```
It starts a local server on `http://127.0.0.1:8765` and opens the interactive dashboard in your default browser.

For headless CLI scan across all drives:
```bash
WinSpaceGuard.exe --scan
```

---

## 📄 License
MIT License — free for personal and commercial use.
