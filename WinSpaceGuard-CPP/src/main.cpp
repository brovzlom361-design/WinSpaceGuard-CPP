#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

namespace fs = std::filesystem;

struct DriveInfo {
    std::string letter; // e.g. "C:"
    double total_gb;
    double free_gb;
    double used_gb;
};

struct ScanItem {
    std::string id;
    std::string drive;
    std::string name_en;
    std::string name_ru;
    std::string path;
    uint64_t size_bytes;
    std::string risk; // "safe", "caution", "danger"
    std::string what_en;
    std::string what_ru;
    std::string impact_en;
    std::string impact_ru;
};

static std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

static std::string jsonEscape(const std::string& s) {
    std::ostringstream o;
    for (unsigned char c : s) {
        switch (c) {
            case '"': o << "\\\""; break;
            case '\\': o << "\\\\"; break;
            case '\b': o << "\\b"; break;
            case '\f': o << "\\f"; break;
            case '\n': o << "\\n"; break;
            case '\r': o << "\\r"; break;
            case '\t': o << "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    o << buf;
                } else {
                    o << c;
                }
        }
    }
    return o.str();
}

static std::string getEnvStr(const char* name) {
    char buf[32768];
    DWORD len = GetEnvironmentVariableA(name, buf, sizeof(buf));
    if (len == 0 || len >= sizeof(buf)) return "";
    return std::string(buf, len);
}

static uint64_t calcDirSize(const fs::path& p) {
    std::error_code ec;
    if (!fs::exists(p, ec)) return 0;
    if (fs::is_regular_file(p, ec)) return fs::file_size(p, ec);

    uint64_t total = 0;
    auto opts = fs::directory_options::skip_permission_denied;
    for (fs::recursive_directory_iterator it(p, opts, ec), end; it != end; it.increment(ec)) {
        if (ec) continue;
        if (it->is_symlink(ec)) {
            it.disable_recursion_pending();
            continue;
        }
        if (it->is_regular_file(ec)) {
            uint64_t sz = it->file_size(ec);
            if (!ec) total += sz;
        }
    }
    return total;
}

static std::vector<DriveInfo> getAvailableDrives() {
    std::vector<DriveInfo> drives;
    char buf[512];
    DWORD len = GetLogicalDriveStringsA(sizeof(buf), buf);
    if (len == 0) return drives;

    for (char* p = buf; *p; p += strlen(p) + 1) {
        UINT type = GetDriveTypeA(p);
        if (type == DRIVE_FIXED || type == DRIVE_REMOVABLE) {
            ULARGE_INTEGER freeBytes{}, totalBytes{}, totalFree{};
            if (GetDiskFreeSpaceExA(p, &freeBytes, &totalBytes, &totalFree)) {
                double tot = static_cast<double>(totalBytes.QuadPart) / (1024.0 * 1024.0 * 1024.0);
                double fre = static_cast<double>(totalFree.QuadPart) / (1024.0 * 1024.0 * 1024.0);
                std::string ltr(p);
                if (ltr.size() >= 2) ltr = ltr.substr(0, 2); // "C:"
                drives.push_back({ltr, tot, fre, tot - fre});
            }
        }
    }
    return drives;
}

static bool isProtectedPath(const std::string& rawPath) {
    std::string p = toLower(rawPath);
    while (!p.empty() && (p.back() == '\\' || p.back() == '/')) p.pop_back();
    if (p.size() <= 2) return true; // Root drive like "c:"
    if (p == "c:\\windows" || p == "c:\\windows\\winsxs" || p == "c:\\program files" || p == "c:\\program files (x86)") {
        return true;
    }
    if (p.find("\\appdata\\local\\programs") != std::string::npos) return true;
    if (p.find("\\windows\\system32") != std::string::npos) return true;
    return false;
}

static void addIfHeavy(std::vector<ScanItem>& items, const ScanItem& tpl, uint64_t minBytes = 10ULL * 1024 * 1024) {
    std::error_code ec;
    if (!fs::exists(tpl.path, ec)) return;
    uint64_t sz = calcDirSize(tpl.path);
    if (sz >= minBytes) {
        ScanItem item = tpl;
        item.size_bytes = sz;
        items.push_back(item);
    }
}

static std::vector<ScanItem> scanDriveTargets(const std::string& driveFilter) {
    std::vector<ScanItem> items;
    auto drives = getAvailableDrives();
    std::string localApp = getEnvStr("LOCALAPPDATA");
    std::string appData = getEnvStr("APPDATA");
    std::string tempDir = getEnvStr("TEMP");
    std::string sysDrive = getEnvStr("SystemDrive");
    if (sysDrive.empty()) sysDrive = "C:";

    for (const auto& d : drives) {
        if (driveFilter != "ALL" && toLower(d.letter) != toLower(driveFilter)) continue;

        // 1. Recycle Bin on every drive
        addIfHeavy(items, {
            "recycle_" + d.letter, d.letter,
            "Recycle Bin (" + d.letter + ")", "Корзина (" + d.letter + ")",
            d.letter + "\\$RECYCLE.BIN", 0, "safe",
            "Deleted files waiting in Recycle Bin on drive " + d.letter + ".",
            "Удалённые файлы, которые всё ещё занимают место в Корзине на диске " + d.letter + ".",
            "Permanently empties the Recycle Bin on this drive.",
            "Окончательно очищает Корзину на этом диске и возвращает место."
        }, 5ULL * 1024 * 1024);

        // 2. Common Temp / Cache folders at top-level or depth 2 on any drive
        std::vector<std::pair<std::string, std::string>> genericDirs = {
            {"Temp", "Temporary installer/app folder on " + d.letter},
            {"tmp", "Temporary working files on " + d.letter},
            {".pnpm-store", "pnpm global package store cache"},
            {"CrashDumps", "Application crash memory dumps"}
        };
        for (const auto& gd : genericDirs) {
            std::string full = d.letter + "\\" + gd.first;
            if (toLower(full) == "c:\\temp") continue; // Handled below with specific description
            addIfHeavy(items, {
                "gen_" + d.letter + "_" + gd.first, d.letter,
                gd.first + " (" + d.letter + ")", "Временная папка " + gd.first + " (" + d.letter + ")",
                full, 0, "safe",
                gd.second,
                "Временная папка/кэш на диске " + d.letter + ".",
                "Safe to clean temporary data; active locked files are skipped automatically.",
                "Безопасно очищать. Занятые сейчас файлы система пропустит сама."
            });
        }

        // 3. Scan 1-2 levels deep for dev/build caches (node_modules, __pycache__, .cache) on non-system drives or user projects
        std::error_code ec;
        for (const auto& top : fs::directory_iterator(d.letter + "\\", fs::directory_options::skip_permission_denied, ec)) {
            if (ec || !top.is_directory(ec)) continue;
            std::string topName = toLower(top.path().filename().string());
            if (topName == "windows" || topName == "program files" || topName == "program files (x86)" || topName == "$recycle.bin" || topName == "system volume information") {
                continue;
            }
            for (const auto& sub : fs::directory_iterator(top.path(), fs::directory_options::skip_permission_denied, ec)) {
                if (ec || !sub.is_directory(ec)) continue;
                std::string subName = toLower(sub.path().filename().string());
                if (subName == "node_modules" || subName == "__pycache__" || subName == ".cache") {
                    addIfHeavy(items, {
                        "dev_" + sub.path().string(), d.letter,
                        "Dev Cache: " + sub.path().filename().string(),
                        "Кэш разработки: " + sub.path().filename().string(),
                        sub.path().string(), 0, "caution",
                        "Downloaded dependencies or build cache inside project folder.",
                        "Скачанные зависимости или кэш сборки внутри папки проекта.",
                        "Safe to delete for archived projects; can be restored via npm/pip install.",
                        "Можно удалить для старых проектов (при необходимости восстановится через npm/pip)."
                    }, 50ULL * 1024 * 1024);
                }
            }
        }

        // 4. System Drive (C:) specific knowledge base
        if (toLower(d.letter) == toLower(sysDrive)) {
            if (!localApp.empty()) {
                addIfHeavy(items, {"pip_cache", d.letter, "Python pip Cache", "Кэш библиотек Python (pip)", localApp + "\\pip", 0, "safe",
                    "Cached wheel/tar archives downloaded by pip.", "Кэш скачанных установочных архивов библиотек Python.",
                    "Installed Python packages stay intact.", "Установленные библиотеки продолжат работать."});
                addIfHeavy(items, {"npm_cache", d.letter, "Node.js npm Cache", "Кэш пакетов Node.js (npm)", localApp + "\\npm-cache", 0, "safe",
                    "Cached npm package tarballs.", "Временный кэш скачанных npm-пакетов.",
                    "Zero impact on existing projects.", "На работающие проекты не влияет."});
                addIfHeavy(items, {"lm_upd", d.letter, "LM Studio Updater Cache", "Кэш обновлений LM Studio", localApp + "\\lm-studio-updater", 0, "safe",
                    "Downloaded installer packages for LM Studio updates.", "Скачанный старый установщик обновлений LM Studio.",
                    "LM Studio app itself remains untouched.", "Сама программа LM Studio не пострадает."});
                addIfHeavy(items, {"chrome_c", d.letter, "Google Chrome Cache", "Кэш Google Chrome", localApp + "\\Google\\Chrome\\User Data\\Default\\Cache", 0, "safe",
                    "Web page images and scripts cache.", "Кэш картинок и скриптов сайтов.",
                    "Bookmarks, tabs and passwords are safe.", "Пароли и закладки остаются на месте."});
                addIfHeavy(items, {"yandex_c", d.letter, "Yandex Browser Cache", "Кэш Яндекс.Браузера", localApp + "\\Yandex\\YandexBrowser\\User Data\\Default\\Cache", 0, "safe",
                    "Web page media cache.", "Кэш страниц и картинок в Яндекс.Браузере.",
                    "Bookmarks and passwords are safe.", "Закладки и пароли не затрагиваются."});
                addIfHeavy(items, {"spotify_c", d.letter, "Spotify Audio Cache", "Аудиокэш Spotify", localApp + "\\Spotify\\Storage", 0, "safe",
                    "Locally cached audio tracks.", "Кэш прослушанных треков Spotify.",
                    "Account and playlists stay in the cloud.", "Аккаунт и плейлисты не пострадают."});
                addIfHeavy(items, {"pw_c", d.letter, "Playwright Browsers", "Браузеры Playwright", localApp + "\\ms-playwright", 0, "caution",
                    "Headless Chromium/Firefox binaries for automation.", "Скачанные браузеры для автотестов и парсинга.",
                    "Delete if not running Playwright scripts right now.", "Удаляй, если сейчас не запускаешь скрипты Playwright."});
                addIfHeavy(items, {"arduino_c", d.letter, "Arduino15 Board SDKs", "Пакеты плат Arduino15", localApp + "\\Arduino15", 0, "caution",
                    "Compilers and board packages for Arduino/ESP32.", "Компиляторы и SDK для прошивки микроконтроллеров.",
                    "Safe to delete if you no longer flash microcontrollers.", "Если не прошиваешь платы сейчас — можно удалять."});
                addIfHeavy(items, {"programs_p", d.letter, "Installed User Programs", "Установленные программы (Programs)", localApp + "\\Programs", 0, "danger",
                    "Actual installed applications (VS Code, Python, etc.).", "Папка с самими установленными программами.",
                    "PROTECTED: Do not delete manually!", "ЗАЩИЩЕНО: Не удалять! Сломает программы."});
            }
            if (!appData.empty()) {
                addIfHeavy(items, {"discord_c", d.letter, "Discord Media Cache", "Медиакэш Discord", appData + "\\discord\\Cache", 0, "safe",
                    "Cached images and GIFs from Discord chats.", "Кэш просмотренных картинок и гифок в Discord.",
                    "Messages and account are safe.", "Аккаунт и переписки не затрагиваются."});
            }
            if (!tempDir.empty()) {
                addIfHeavy(items, {"user_temp", d.letter, "User %TEMP% Folder", "Системная папка %TEMP%", tempDir, 0, "safe",
                    "Windows user temporary files.", "Временные файлы текущего пользователя.",
                    "Safe to wipe; in-use files are skipped.", "Безопасно очищать; занятые файлы пропускаются."});
            }
            addIfHeavy(items, {"c_temp", d.letter, "C:\\Temp Installers", "C:\\Temp (остатки установщиков)", "C:\\Temp", 0, "safe",
                "Temporary unpacked installers and logs.", "Временные папки установщиков и апдейтеров.",
                "Safe to clean completely.", "Чистый мусор, безопасно удалять."});
            addIfHeavy(items, {"nv_dl", d.letter, "NVIDIA Driver Installers", "Старые установщики NVIDIA", "C:\\ProgramData\\NVIDIA Corporation\\Downloader", 0, "safe",
                "Archived old GPU driver installers.", "Архивы старых скачанных драйверов видеокарты.",
                "Active GPU driver is already installed in Windows.", "Текущий драйвер уже установлен, удалять безопасно."});
            addIfHeavy(items, {"winsxs_p", d.letter, "Windows Component Store (WinSxS)", "Системное хранилище WinSxS", "C:\\Windows\\WinSxS", 0, "danger",
                "Critical Windows system component store.", "Критическое хранилище компонентов Windows.",
                "PROTECTED: Manual deletion breaks Windows!", "ЗАЩИЩЕНО: Удаление сломает Windows!"});
        }
    }

    std::sort(items.begin(), items.end(), [](const ScanItem& a, const ScanItem& b) {
        return a.size_bytes > b.size_bytes;
    });
    return items;
}

static uint64_t cleanDirectoryContents(const std::string& rawPath, int& skippedCount) {
    if (isProtectedPath(rawPath)) return 0;
    std::error_code ec;
    fs::path p(rawPath);
    if (!fs::exists(p, ec)) return 0;

    uint64_t before = calcDirSize(p);
    for (const auto& entry : fs::directory_iterator(p, fs::directory_options::skip_permission_denied, ec)) {
        if (ec) continue;
        std::error_code delEc;
        fs::remove_all(entry.path(), delEc);
        if (delEc) skippedCount++;
    }
    uint64_t after = calcDirSize(p);
    return (before > after) ? (before - after) : 0;
}

static std::string buildScanJson(const std::string& driveFilter) {
    auto drives = getAvailableDrives();
    auto items = scanDriveTargets(driveFilter);

    std::ostringstream ss;
    ss << "{\"drives\":[";
    for (size_t i = 0; i < drives.size(); ++i) {
        if (i) ss << ",";
        ss << "{\"letter\":\"" << jsonEscape(drives[i].letter) << "\","
           << "\"total_gb\":" << drives[i].total_gb << ","
           << "\"free_gb\":" << drives[i].free_gb << ","
           << "\"used_gb\":" << drives[i].used_gb << "}";
    }
    ss << "],\"items\":[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) ss << ",";
        double gb = static_cast<double>(items[i].size_bytes) / (1024.0 * 1024.0 * 1024.0);
        double mb = static_cast<double>(items[i].size_bytes) / (1024.0 * 1024.0);
        ss << "{\"id\":\"" << jsonEscape(items[i].id) << "\","
           << "\"drive\":\"" << jsonEscape(items[i].drive) << "\","
           << "\"name_en\":\"" << jsonEscape(items[i].name_en) << "\","
           << "\"name_ru\":\"" << jsonEscape(items[i].name_ru) << "\","
           << "\"path\":\"" << jsonEscape(items[i].path) << "\","
           << "\"size_bytes\":" << items[i].size_bytes << ","
           << "\"size_gb\":" << gb << ","
           << "\"size_mb\":" << mb << ","
           << "\"risk\":\"" << items[i].risk << "\","
           << "\"what_en\":\"" << jsonEscape(items[i].what_en) << "\","
           << "\"what_ru\":\"" << jsonEscape(items[i].what_ru) << "\","
           << "\"impact_en\":\"" << jsonEscape(items[i].impact_en) << "\","
           << "\"impact_ru\":\"" << jsonEscape(items[i].impact_ru) << "\"}";
    }
    ss << "]}";
    return ss.str();
}

// Very lightweight JSON array parser for {"paths":["...","..."]}
static std::vector<std::string> parsePathsFromBody(const std::string& body) {
    std::vector<std::string> out;
    size_t pos = body.find("\"paths\"");
    if (pos == std::string::npos) return out;
    size_t arrStart = body.find('[', pos);
    size_t arrEnd = body.find(']', arrStart);
    if (arrStart == std::string::npos || arrEnd == std::string::npos) return out;

    std::string arr = body.substr(arrStart + 1, arrEnd - arrStart - 1);
    bool inStr = false;
    std::string cur;
    for (size_t i = 0; i < arr.size(); ++i) {
        char c = arr[i];
        if (!inStr) {
            if (c == '"') { inStr = true; cur.clear(); }
        } else {
            if (c == '\\' && i + 1 < arr.size()) {
                char nxt = arr[i + 1];
                if (nxt == '\\' || nxt == '"' || nxt == '/') { cur.push_back(nxt); i++; }
                else cur.push_back(c);
            } else if (c == '"') {
                inStr = false;
                if (!cur.empty()) out.push_back(cur);
            } else {
                cur.push_back(c);
            }
        }
    }
    return out;
}

static const char* HTML_DASHBOARD = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WinSpaceGuard C++17 — Multi-Drive Safe Cleaner</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; }
  body { background: #0b1120; color: #f8fafc; padding: 24px; min-height: 100vh; }
  .wrap { max-width: 1120px; margin: 0 auto; }
  .head { display: flex; justify-content: space-between; align-items: center; background: #1e293b; padding: 20px 24px; border-radius: 14px; border: 1px solid #334155; margin-bottom: 18px; flex-wrap: wrap; gap: 16px; }
  .lang-box { display: flex; gap: 6px; }
  .l-btn { background: #0f172a; border: 1px solid #334155; color: #94a3b8; padding: 6px 12px; border-radius: 6px; font-weight: 700; cursor: pointer; }
  .l-btn.active { background: #38bdf8; color: #0f172a; border-color: #38bdf8; }
  .drives-bar { display: grid; grid-template-columns: repeat(auto-fill, minmax(165px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .drv-card { background: #1e293b; border: 2px solid #334155; border-radius: 12px; padding: 14px; cursor: pointer; transition: 0.15s; }
  .drv-card.active { border-color: #38bdf8; background: #0f172a; }
  .drv-top { display: flex; justify-content: space-between; font-weight: 800; font-size: 16px; margin-bottom: 6px; }
  .drv-bar-bg { height: 7px; background: #334155; border-radius: 4px; overflow: hidden; margin-bottom: 6px; }
  .drv-bar-fill { height: 100%; background: #38bdf8; }
  .drv-bar-fill.crit { background: #ef4444; }
  .drv-sub { font-size: 11.5px; color: #94a3b8; }
  .toolbar { display: flex; justify-content: space-between; align-items: center; background: #0f172a; padding: 14px 18px; border-radius: 12px; border: 1px solid #1e293b; margin-bottom: 16px; flex-wrap: wrap; gap: 10px; }
  .btn { padding: 10px 16px; border-radius: 8px; border: none; font-weight: 700; font-size: 13px; cursor: pointer; }
  .btn-safe { background: #059669; color: #fff; }
  .btn-clean { background: #e11d48; color: #fff; }
  .btn-clean:disabled { opacity: 0.4; cursor: not-allowed; }
  .list { display: flex; flex-direction: column; gap: 12px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 16px 20px; display: flex; gap: 14px; align-items: flex-start; }
  .card.risk-safe { border-left: 5px solid #22c55e; }
  .card.risk-caution { border-left: 5px solid #eab308; }
  .card.risk-danger { border-left: 5px solid #ef4444; opacity: 0.72; }
  .card input { width: 20px; height: 20px; margin-top: 3px; accent-color: #22c55e; cursor: pointer; }
  .c-main { flex: 1; }
  .c-top { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 6px; flex-wrap: wrap; }
  .c-title { font-size: 15.5px; font-weight: 800; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .badge { font-size: 10px; font-weight: 800; padding: 3px 8px; border-radius: 5px; text-transform: uppercase; }
  .b-safe { background: rgba(34,197,94,0.18); color: #4ade80; }
  .b-caution { background: rgba(234,179,8,0.18); color: #facc15; }
  .b-danger { background: rgba(239,68,68,0.18); color: #f87171; }
  .c-size { font-size: 17px; font-weight: 900; color: #38bdf8; }
  .c-path { font-family: monospace; font-size: 12px; color: #94a3b8; background: #0f172a; padding: 4px 8px; border-radius: 4px; display: inline-block; margin-bottom: 8px; }
  .c-desc { font-size: 13px; color: #cbd5e1; line-height: 1.45; }
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <div>
      <h1 style="font-size:21px; margin-bottom:4px;">WinSpaceGuard C++17</h1>
      <p id="subTitle" style="color:#94a3b8; font-size:13px;">Multi-Drive Disk Analyzer & Safe Cleaner</p>
    </div>
    <div style="display:flex; align-items:center; gap:16px;">
      <div style="text-align:right;">
        <div id="selGb" style="font-size:20px; font-weight:900; color:#4ade80;">0.00 GB</div>
        <div id="selLbl" style="font-size:11px; color:#94a3b8; text-transform:uppercase;">Selected to clean</div>
      </div>
      <div class="lang-box">
        <button class="l-btn active" onclick="setLang('en', this)">EN</button>
        <button class="l-btn" onclick="setLang('ru', this)">RU</button>
      </div>
    </div>
  </div>

  <div class="drives-bar" id="drivesBar"></div>

  <div class="toolbar">
    <div style="display:flex; gap:10px; flex-wrap:wrap;">
      <button class="btn" style="background:#334155;color:#fff;" onclick="scan(activeDrive)" id="btnRescan">Rescan</button>
      <button class="btn btn-safe" onclick="selectSafe()" id="btnSafe">Select All Safe</button>
    </div>
    <button class="btn btn-clean" id="btnClean" onclick="cleanSelected()" disabled>Clean Selected</button>
  </div>

  <div class="list" id="list"></div>
</div>

<script>
let lang = 'en';
let activeDrive = 'ALL';
let data = null;

const T = {
  en: { sub: 'Multi-Drive Disk Analyzer & Safe Cleaner', sel: 'Selected to clean', rescan: 'Rescan', safeBtn: 'Select All Safe', cleanBtn: 'Clean Selected', allDrives: 'All Drives', freeOf: 'free of', safe: 'SAFE', caution: 'CAUTION', danger: 'PROTECTED', what: 'What is it:', impact: 'After deletion:' },
  ru: { sub: 'Анализатор всех дисков и безопасная очистка', sel: 'Выбрано к удалению', rescan: 'Пересканировать', safeBtn: 'Выбрать всё безопасное', cleanBtn: 'Очистить выбранное', allDrives: 'Все диски', freeOf: 'свободно из', safe: 'БЕЗОПАСНО', caution: 'НА УСМОТРЕНИЕ', danger: 'ЗАЩИЩЕНО', what: 'Что это:', impact: 'После удаления:' }
};

function setLang(l, btn) {
  lang = l;
  document.querySelectorAll('.l-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('subTitle').innerText = T[l].sub;
  document.getElementById('selLbl').innerText = T[l].sel;
  document.getElementById('btnRescan').innerText = T[l].rescan;
  document.getElementById('btnSafe').innerText = T[l].safeBtn;
  document.getElementById('btnClean').innerText = T[l].cleanBtn;
  render();
}

async function scan(drv) {
  activeDrive = drv || 'ALL';
  document.getElementById('list').innerHTML = '<div style="text-align:center;padding:40px;color:#94a3b8;">Scanning...</div>';
  const r = await fetch('/api/scan?drive=' + encodeURIComponent(activeDrive));
  data = await r.json();
  render();
}

function render() {
  if (!data) return;
  const t = T[lang];
  let dHtml = `<div class="drv-card ${activeDrive==='ALL'?'active':''}" onclick="scan('ALL')"><div class="drv-top"><span>${t.allDrives}</span><span>${data.drives.length}</span></div><div class="drv-sub">C: .. Z:</div></div>`;
  dHtml += data.drives.map(d => {
    const pct = d.total_gb > 0 ? Math.round((d.used_gb / d.total_gb) * 100) : 0;
    return `<div class="drv-card ${activeDrive===d.letter?'active':''}" onclick="scan('${d.letter}')">
      <div class="drv-top"><span>${d.letter}</span><span>${pct}%</span></div>
      <div class="drv-bar-bg"><div class="drv-bar-fill ${pct>85?'crit':''}" style="width:${pct}%"></div></div>
      <div class="drv-sub">${d.free_gb.toFixed(1)} GB ${t.freeOf} ${d.total_gb.toFixed(0)} GB</div>
    </div>`;
  }).join('');
  document.getElementById('drivesBar').innerHTML = dHtml;

  const list = document.getElementById('list');
  if (!data.items.length) { list.innerHTML = '<div style="text-align:center;padding:40px;color:#94a3b8;">No heavy caches found on selected drive.</div>'; updateSel(); return; }
  list.innerHTML = data.items.map(it => {
    const dis = it.risk === 'danger' ? 'disabled' : '';
    const badge = it.risk === 'safe' ? `<span class="badge b-safe">${t.safe}</span>` : it.risk === 'caution' ? `<span class="badge b-caution">${t.caution}</span>` : `<span class="badge b-danger">${t.danger}</span>`;
    const sz = it.size_gb >= 1 ? it.size_gb.toFixed(2) + ' GB' : it.size_mb.toFixed(1) + ' MB';
    const name = lang === 'ru' ? it.name_ru : it.name_en;
    const what = lang === 'ru' ? it.what_ru : it.what_en;
    const imp = lang === 'ru' ? it.impact_ru : it.impact_en;
    return `<div class="card risk-${it.risk}">
      <input type="checkbox" class="chk" data-path="${it.path}" data-bytes="${it.size_bytes}" ${dis} onchange="updateSel()">
      <div class="c-main">
        <div class="c-top"><div class="c-title">${name} ${badge}</div><div class="c-size">${sz}</div></div>
        <div class="c-path">${it.path}</div>
        <div class="c-desc"><div><b>${t.what}</b> ${what}</div><div><b>${t.impact}</b> ${imp}</div></div>
      </div>
    </div>`;
  }).join('');
  updateSel();
}

function selectSafe() {
  document.querySelectorAll('.chk').forEach(c => { if (c.closest('.card').classList.contains('risk-safe')) c.checked = true; });
  updateSel();
}

function updateSel() {
  let b = 0, cnt = 0;
  document.querySelectorAll('.chk:checked').forEach(c => { b += Number(c.dataset.bytes || 0); cnt++; });
  document.getElementById('selGb').innerText = (b / (1024**3)).toFixed(2) + ' GB';
  document.getElementById('btnClean').disabled = (cnt === 0);
}

async function cleanSelected() {
  const paths = [];
  document.querySelectorAll('.chk:checked').forEach(c => paths.push(c.dataset.path));
  if (!paths.length) return;
  if (!confirm('Clean ' + paths.length + ' selected folders?')) return;
  const r = await fetch('/api/clean', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({paths}) });
  const res = await r.json();
  alert('Freed: ' + (res.freed_bytes / (1024**3)).toFixed(2) + ' GB');
  scan(activeDrive);
}

window.onload = () => scan('ALL');
</script>
</body>
</html>)HTML";

static void sendHttpResponse(SOCKET client, int code, const std::string& contentType, const std::string& body) {
    std::ostringstream hdr;
    hdr << "HTTP/1.1 " << code << (code == 200 ? " OK" : " Not Found") << "\r\n"
        << "Content-Type: " << contentType << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n\r\n";
    std::string full = hdr.str() + body;
    send(client, full.c_str(), static_cast<int>(full.size()), 0);
}

int main(int argc, char* argv[]) {
    if (argc > 1 && std::string(argv[1]) == "--scan") {
        std::cout << buildScanJson("ALL") << std::endl;
        return 0;
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed\n";
        return 1;
    }

    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons(8766);

    if (bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR || listen(srv, SOMAXCONN) == SOCKET_ERROR) {
        std::cerr << "Failed to bind/listen on port 8766\n";
        closesocket(srv);
        WSACleanup();
        return 1;
    }

    std::cout << "WinSpaceGuard C++17 running at http://127.0.0.1:8766\n";
    ShellExecuteA(nullptr, "open", "http://127.0.0.1:8766", nullptr, nullptr, SW_SHOWNORMAL);

    while (true) {
        SOCKET cli = accept(srv, nullptr, nullptr);
        if (cli == INVALID_SOCKET) continue;

        std::string req;
        char buf[4096];
        int n = recv(cli, buf, sizeof(buf), 0);
        if (n > 0) req.append(buf, n);

        size_t hdrEnd = req.find("\r\n\r\n");
        if (hdrEnd != std::string::npos) {
            std::string headers = req.substr(0, hdrEnd);
            std::string body = req.substr(hdrEnd + 4);

            size_t clPos = toLower(headers).find("content-length:");
            if (clPos != std::string::npos) {
                size_t lineEnd = headers.find("\r\n", clPos);
                int cl = std::stoi(headers.substr(clPos + 15, lineEnd - (clPos + 15)));
                while (static_cast<int>(body.size()) < cl) {
                    int m = recv(cli, buf, sizeof(buf), 0);
                    if (m <= 0) break;
                    body.append(buf, m);
                }
            }

            if (headers.rfind("GET / ", 0) == 0) {
                sendHttpResponse(cli, 200, "text/html; charset=utf-8", HTML_DASHBOARD);
            } else if (headers.rfind("GET /api/scan", 0) == 0) {
                std::string drv = "ALL";
                size_t q = headers.find("drive=");
                if (q != std::string::npos) {
                    size_t sp = headers.find(' ', q);
                    drv = headers.substr(q + 6, sp - (q + 6));
                    size_t pct = drv.find("%3A");
                    if (pct != std::string::npos) drv.replace(pct, 3, ":");
                }
                sendHttpResponse(cli, 200, "application/json; charset=utf-8", buildScanJson(drv));
            } else if (headers.rfind("POST /api/clean", 0) == 0) {
                auto paths = parsePathsFromBody(body);
                uint64_t freed = 0;
                int skipped = 0;
                for (const auto& p : paths) freed += cleanDirectoryContents(p, skipped);
                std::ostringstream resp;
                resp << "{\"freed_bytes\":" << freed << ",\"skipped\":" << skipped << "}";
                sendHttpResponse(cli, 200, "application/json; charset=utf-8", resp.str());
            } else {
                sendHttpResponse(cli, 404, "text/plain", "Not Found");
            }
        }
        closesocket(cli);
    }

    closesocket(srv);
    WSACleanup();
    return 0;
}
