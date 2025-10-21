#include <stdio.h>
#include <fstream>
#include <iostream>


#include <random>
#include <chrono>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif


#include "KeyFinder.h"
#include "AddressUtil.h"
#include "util.h"
#include "secp256k1.h"
#include "CmdParse.h"
#include "Logger.h"
#include "ConfigFile.h"

#include "DeviceManager.h"
#include <atomic>

static std::atomic<bool> g_found(false);
static std::string g_foundLine;

// mini-range atual (preenchido no run(), ver abaixo)
static secp256k1::uint256 g_rangeStart(1);
static secp256k1::uint256 g_rangeEnd(1);


#ifdef BUILD_CUDA
#include "CudaKeySearchDevice.h"
#endif

#ifdef BUILD_OPENCL
#include "CLKeySearchDevice.h"
#endif

struct RunConfig {
    secp256k1::uint256 startKey;
    secp256k1::uint256 nextKey;
    secp256k1::uint256 endKey;
    uint64_t statusInterval;
    uint64_t checkpointInterval;
    unsigned int threads;
    unsigned int blocks;
    unsigned int pointsPerThread;
    int compression;
    std::vector<std::string> targets;
    std::string targetsFile;
    std::string checkpointFile;
    int device;
    std::string resultsFile;
    uint64_t totalkeys;
    unsigned int elapsed;
    secp256k1::uint256 stride;
    bool follow;
    uint64_t hybridStep;


    RunConfig()
        : startKey(1),
        nextKey(1),
        endKey(secp256k1::N - 1),
        statusInterval(1800),
        checkpointInterval(60000),
        threads(0),
        blocks(0),
        pointsPerThread(0),
        compression(PointCompressionType::COMPRESSED),
        device(0),
        totalkeys(0),
        elapsed(0),
        stride(1),
        follow(false),
        hybridStep(0) {
    }
};

static RunConfig _config;

std::vector<DeviceManager::DeviceInfo> _devices;

void writeCheckpoint(secp256k1::uint256 nextKey);

static uint64_t _lastUpdate = 0;
static uint64_t _runningTime = 0;
static uint64_t _startTime = 0;

/**
* Callback to display the private key
*/
void resultCallback(KeySearchResult info)
{
    // A privateKey já vem correta do device - não precisa normalizar!

    std::string line = info.address + " " +
        info.privateKey.toString(16) + " " +
        info.publicKey.toString(info.compressed);

    std::string outFile = _config.resultsFile.length() ? _config.resultsFile : "found.txt";
    util::appendToFile(outFile, line);

    // ============================================
    // 🎉 CELEBRAÇÃO ÉPICA 🎉
    // ============================================

    // Limpa a tela
#ifdef _WIN32
    system("cls");
#else
    system("clear");
#endif

    // Banner gigante com cores (ANSI escape codes)
    printf("\n\n");
    printf("\033[1;32m"); // Verde brilhante
    printf("████████████████████████████████████████████████████████████████████\n");
    printf("█                                                                  █\n");
    printf("█  ██████╗ ██╗████████╗ ██████╗ ██████╗ ██╗███╗   ██╗            █\n");
    printf("█  ██╔══██╗██║╚══██╔══╝██╔════╝██╔═══██╗██║████╗  ██║            █\n");
    printf("█  ██████╔╝██║   ██║   ██║     ██║   ██║██║██╔██╗ ██║            █\n");
    printf("█  ██╔══██╗██║   ██║   ██║     ██║   ██║██║██║╚██╗██║            █\n");
    printf("█  ██████╔╝██║   ██║   ╚██████╗╚██████╔╝██║██║ ╚████║            █\n");
    printf("█  ╚═════╝ ╚═╝   ╚═╝    ╚═════╝ ╚═════╝ ╚═╝╚═╝  ╚═══╝            █\n");
    printf("█                                                                  █\n");
    printf("█          ███████╗ ██████╗ ██╗   ██╗███╗   ██╗██████╗           █\n");
    printf("█          ██╔════╝██╔═══██╗██║   ██║████╗  ██║██╔══██╗          █\n");
    printf("█          █████╗  ██║   ██║██║   ██║██╔██╗ ██║██║  ██║          █\n");
    printf("█          ██╔══╝  ██║   ██║██║   ██║██║╚██╗██║██║  ██║          █\n");
    printf("█          ██║     ╚██████╔╝╚██████╔╝██║ ╚████║██████╔╝          █\n");
    printf("█          ╚═╝      ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝           █\n");
    printf("█                                                                  █\n");
    printf("████████████████████████████████████████████████████████████████████\n");
    printf("\033[0m"); // Reset cor
    printf("\n");

    // Efeito de "piscar" com cores alternadas
    for (int i = 0; i < 5; i++) {
        printf("\033[1;33m*** KEY FOUND! KEY FOUND! KEY FOUND! ***\033[0m\n");
#ifdef _WIN32
        Sleep(200);
#else
        usleep(200000);
#endif
        printf("\033[1;31m*** KEY FOUND! KEY FOUND! KEY FOUND! ***\033[0m\n");
#ifdef _WIN32
        Sleep(200);
#else
        usleep(200000);
#endif
    }

    printf("\n");
    printf("\033[1;36m"); // Ciano brilhante
    printf("╔══════════════════════════════════════════════════════════════════╗\n");
    printf("║                         RESULTADO FINAL                          ║\n");
    printf("╚══════════════════════════════════════════════════════════════════╝\n");
    printf("\033[0m");

    printf("\n");
    printf("\033[1;37m📍 Address:\033[0m\n");
    printf("   \033[1;32m%s\033[0m\n\n", info.address.c_str());

    printf("\033[1;37m🔑 Private Key:\033[0m\n");
    printf("   \033[1;33m%s\033[0m\n\n", info.privateKey.toString(16).c_str());

    printf("\033[1;37m🔓 Public Key:\033[0m\n");
    printf("   \033[1;35m%s\033[0m\n\n", info.publicKey.toString(info.compressed).c_str());

    printf("\033[1;36m");
    printf("╔══════════════════════════════════════════════════════════════════╗\n");
    printf("║           Resultado salvo em: %-34s ║\n", outFile.c_str());
    printf("╚══════════════════════════════════════════════════════════════════╝\n");
    printf("\033[0m");

    printf("\n\n");

    // Beep sonoro (7 beeps)
    for (int i = 0; i < 7; i++) {
        printf("\a"); // Bell character
        fflush(stdout);
#ifdef _WIN32
        Sleep(300);
#else
        usleep(300000);
#endif
    }

    Logger::log(LogLevel::Info, "Found key for address '" + info.address + "'. Written to '" + outFile + "'");

    g_found = true;
    g_foundLine = line;
    exit(0);
}




/**
Callback to display progress
*/
void statusCallback(KeySearchStatus info)
{
    std::string speedStr;

    if (info.speed < 0.01) {
        speedStr = "< 0.01 MKey/s";
    }
    else {
        speedStr = util::format("%.2f", info.speed) + " MKey/s";
    }

    std::string totalStr = "(" + util::formatThousands(_config.totalkeys + info.total) + " total)";

    std::string timeStr = "[" + util::formatSeconds((unsigned int)((_config.elapsed + info.totalTime) / 1000)) + "]";

    std::string usedMemStr = util::format((info.deviceMemory - info.freeMemory) / (1024 * 1024));

    std::string totalMemStr = util::format(info.deviceMemory / (1024 * 1024));

    std::string targetStr = util::format(info.targets) + " target" + (info.targets > 1 ? "s" : "");


    // Fit device name in 16 characters, pad with spaces if less
    std::string devName = info.deviceName.substr(0, 16);
    devName += std::string(16 - devName.length(), ' ');

    const char* formatStr = NULL;

    if (_config.follow) {
        formatStr = "%s %s/%sMB | %s %s %s %s\n";
    }
    else {
        formatStr = "\r%s %s / %sMB | %s %s %s %s";
    }

    printf(formatStr, devName.c_str(), usedMemStr.c_str(), totalMemStr.c_str(), targetStr.c_str(), speedStr.c_str(), totalStr.c_str(), timeStr.c_str());

    if (_config.checkpointFile.length() > 0) {
        uint64_t t = util::getSystemTime();
        if (t - _lastUpdate >= _config.checkpointInterval) {
            Logger::log(LogLevel::Info, "Checkpoint");
            writeCheckpoint(info.nextKey);
            _lastUpdate = t;
        }
    }
}

/**
 * Parses the start:end key pair. Possible values are:
 start
 start:end
 start:+offset
 :end
 :+offset
 */
bool parseKeyspace(const std::string& s, secp256k1::uint256& start, secp256k1::uint256& end)
{
    size_t pos = s.find(':');

    if (pos == std::string::npos) {
        start = secp256k1::uint256(s);
        end = secp256k1::N - 1;
    }
    else {
        std::string left = s.substr(0, pos);

        if (left.length() == 0) {
            start = secp256k1::uint256(1);
        }
        else {
            start = secp256k1::uint256(left);
        }

        std::string right = s.substr(pos + 1);

        if (right[0] == '+') {
            end = start + secp256k1::uint256(right.substr(1));
        }
        else {
            end = secp256k1::uint256(right);
        }
    }

    return true;
}

void usage()
{
    printf("BitCrack OPTIONS [TARGETS]\n");
    printf("Where TARGETS is one or more addresses\n\n");

    printf("--help                  Display this message\n");
    printf("-c, --compressed        Use compressed points\n");
    printf("-u, --uncompressed      Use Uncompressed points\n");
    printf("--compression  MODE     Specify compression where MODE is\n");
    printf("                          COMPRESSED or UNCOMPRESSED or BOTH\n");
    printf("-d, --device ID         Use device ID\n");
    printf("-b, --blocks N          N blocks\n");
    printf("-t, --threads N         N threads per block\n");
    printf("-p, --points N          N points per thread\n");
    printf("-i, --in FILE           Read addresses from FILE, one per line\n");
    printf("-o, --out FILE          Write keys to FILE\n");
    printf("-f, --follow            Follow text output\n");
    printf("--list-devices          List available devices\n");
    printf("--keyspace KEYSPACE     Specify the keyspace:\n");
    printf("                          START:END\n");
    printf("                          START:+COUNT\n");
    printf("                          START\n");
    printf("                          :END\n");
    printf("                          :+COUNT\n");
    printf("                        Where START, END, COUNT are in hex format\n");
    printf("--stride N              Increment by N keys at a time\n");
    printf("--share M/N             Divide the keyspace into N equal shares, process the Mth share\n");
    printf("--continue FILE         Save/load progress from FILE\n");
    printf("-h, --hybrid N          Enable hybrid random+incremental search with block size N keys\n");

}


/**
 Finds default parameters depending on the device
 */
typedef struct {
    int threads;
    int blocks;
    int pointsPerThread;
}DeviceParameters;

DeviceParameters getDefaultParameters(const DeviceManager::DeviceInfo& device)
{
    DeviceParameters p;
    p.threads = 256;
    p.blocks = 32;
    p.pointsPerThread = 32;

    return p;
}

static KeySearchDevice* getDeviceContext(DeviceManager::DeviceInfo& device, int blocks, int threads, int pointsPerThread)
{
#ifdef BUILD_CUDA
    if (device.type == DeviceManager::DeviceType::CUDA) {
        return new CudaKeySearchDevice((int)device.physicalId, threads, pointsPerThread, blocks);
    }
#endif

#ifdef BUILD_OPENCL
    if (device.type == DeviceManager::DeviceType::OpenCL) {
        return new CLKeySearchDevice(device.physicalId, threads, pointsPerThread, blocks);
    }
#endif

    return NULL;
}

static void printDeviceList(const std::vector<DeviceManager::DeviceInfo>& devices)
{
    for (int i = 0; i < devices.size(); i++) {
        printf("ID:     %d\n", devices[i].id);
        printf("Name:   %s\n", devices[i].name.c_str());
        printf("Memory: %lldMB\n", devices[i].memory / ((uint64_t)1024 * 1024));
        printf("Compute units: %d\n", devices[i].computeUnits);
        printf("\n");
    }
}

bool readAddressesFromFile(const std::string& fileName, std::vector<std::string>& lines)
{
    if (fileName == "-") {
        return util::readLinesFromStream(std::cin, lines);
    }
    else {
        return util::readLinesFromStream(fileName, lines);
    }
}

int parseCompressionString(const std::string& s)
{
    std::string comp = util::toLower(s);

    if (comp == "both") {
        return PointCompressionType::BOTH;
    }

    if (comp == "compressed") {
        return PointCompressionType::COMPRESSED;
    }

    if (comp == "uncompressed") {
        return PointCompressionType::UNCOMPRESSED;
    }

    throw std::string("Invalid compression format: '" + s + "'");
}

static std::string getCompressionString(int mode)
{
    switch (mode) {
    case PointCompressionType::BOTH:
        return "both";
    case PointCompressionType::UNCOMPRESSED:
        return "uncompressed";
    case PointCompressionType::COMPRESSED:
        return "compressed";
    }

    throw std::string("Invalid compression setting '" + util::format(mode) + "'");
}

void writeCheckpoint(secp256k1::uint256 nextKey)
{
    std::ofstream tmp(_config.checkpointFile, std::ios::out);

    tmp << "start=" << _config.startKey.toString() << std::endl;
    tmp << "next=" << nextKey.toString() << std::endl;
    tmp << "end=" << _config.endKey.toString() << std::endl;
    tmp << "blocks=" << _config.blocks << std::endl;
    tmp << "threads=" << _config.threads << std::endl;
    tmp << "points=" << _config.pointsPerThread << std::endl;
    tmp << "compression=" << getCompressionString(_config.compression) << std::endl;
    tmp << "device=" << _config.device << std::endl;
    tmp << "elapsed=" << (_config.elapsed + util::getSystemTime() - _startTime) << std::endl;
    tmp << "stride=" << _config.stride.toString();
    tmp.close();
}

void readCheckpointFile()
{
    if (_config.checkpointFile.length() == 0) {
        return;
    }

    ConfigFileReader reader(_config.checkpointFile);

    if (!reader.exists()) {
        return;
    }

    Logger::log(LogLevel::Info, "Loading ' " + _config.checkpointFile + "'");

    std::map<std::string, ConfigFileEntry> entries = reader.read();

    _config.startKey = secp256k1::uint256(entries["start"].value);
    _config.nextKey = secp256k1::uint256(entries["next"].value);
    _config.endKey = secp256k1::uint256(entries["end"].value);

    if (_config.threads == 0 && entries.find("threads") != entries.end()) {
        _config.threads = util::parseUInt32(entries["threads"].value);
    }
    if (_config.blocks == 0 && entries.find("blocks") != entries.end()) {
        _config.blocks = util::parseUInt32(entries["blocks"].value);
    }
    if (_config.pointsPerThread == 0 && entries.find("points") != entries.end()) {
        _config.pointsPerThread = util::parseUInt32(entries["points"].value);
    }
    if (entries.find("compression") != entries.end()) {
        _config.compression = parseCompressionString(entries["compression"].value);
    }
    if (entries.find("elapsed") != entries.end()) {
        _config.elapsed = util::parseUInt32(entries["elapsed"].value);
    }
    if (entries.find("stride") != entries.end()) {
        _config.stride = util::parseUInt64(entries["stride"].value);
    }

    _config.totalkeys = (_config.nextKey - _config.startKey).toUint64();
}

int run()
{
    if (_config.device < 0 || _config.device >= _devices.size()) {
        Logger::log(LogLevel::Error, "device " + util::format(_config.device) + " does not exist");
        return 1;
    }

    Logger::log(LogLevel::Info, "Compression: " + getCompressionString(_config.compression));
    Logger::log(LogLevel::Info, "Starting at: " + _config.nextKey.toString());
    Logger::log(LogLevel::Info, "Ending at:   " + _config.endKey.toString());
    Logger::log(LogLevel::Info, "Counting by: " + _config.stride.toString());

    try {
        _lastUpdate = util::getSystemTime();
        _startTime = util::getSystemTime();

        DeviceParameters params = getDefaultParameters(_devices[_config.device]);
        if (_config.blocks == 0)          _config.blocks = params.blocks;
        if (_config.threads == 0)         _config.threads = params.threads;
        if (_config.pointsPerThread == 0) _config.pointsPerThread = params.pointsPerThread;

        KeySearchDevice* d = getDeviceContext(_devices[_config.device], _config.blocks, _config.threads, _config.pointsPerThread);
        if (!d) {
            Logger::log(LogLevel::Error, "Failed to create device context");
            return 1;
        }

        // =========================
        // HÍBRIDO (random + incremental)
        // =========================
        if (_config.hybridStep > 0) {
            Logger::log(LogLevel::Info, "Hybrid mode enabled: block size = " + util::format(_config.hybridStep));

            // >>> INICIALIZA UMA VEZ SÓ (gera starting points)
            d->init(_config.startKey, _config.compression, _config.stride);

            std::random_device rd;
            std::mt19937_64 rng(rd());

            secp256k1::uint256 totalRange = _config.endKey - _config.startKey;
            secp256k1::uint256 stepSize = secp256k1::uint256(_config.hybridStep);

            while (true) {
                // Gera offset aleatório
                secp256k1::uint256 randomOffset(0);
                for (int i = 0; i < 4; i++) {
                    uint64_t r = rng();
                    randomOffset = (randomOffset * secp256k1::uint256("18446744073709551616")) + secp256k1::uint256(r);
                }
                while (randomOffset.cmp(totalRange) >= 0) {
                    randomOffset = randomOffset.div(2);
                }

                secp256k1::uint256 randomStart = _config.startKey + randomOffset;
                secp256k1::uint256 randomEnd = randomStart + stepSize;
                if (randomEnd.cmp(_config.endKey) > 0) randomEnd = _config.endKey;
                if (randomStart.cmp(randomEnd) >= 0)   continue;

                Logger::log(LogLevel::Info, "Hybrid jump: " + randomStart.toString(16));

                // >>> APENAS REPOSICIONA (sem regenerar!)
                d->setStartKey(randomStart);

                KeyFinder f(randomStart, randomEnd, _config.compression, d, _config.stride);
                f.setResultCallback(resultCallback);
                f.setStatusInterval(_config.statusInterval);
                f.setStatusCallback(statusCallback);

                if (!_config.targetsFile.empty())
                    f.setTargets(_config.targetsFile);
                else
                    f.setTargets(_config.targets);

                // >>> NÃO chama f.init() pra não chamar device->init() de novo
                // Precisamos ajustar o KeyFinder também...

                f.run();  // <<< isso ainda vai chamar init() internamente :(

                if (g_found.load()) {
                    Logger::log(LogLevel::Info, "Target found. Stopping hybrid search.");
                    delete d;
                    return 0;
                }

                if (_config.targets.size() == 0) {
                    Logger::log(LogLevel::Info, "No targets remaining.");
                    delete d;
                    return 0;
                }
            }

            delete d;
            return 0;
        }




        // =========================
        // MODO NORMAL (sequencial)
        // =========================
        // >>> define mini-range global pro callback
        g_rangeStart = _config.nextKey;
        g_rangeEnd = _config.endKey;

        d->init(_config.nextKey, _config.compression, _config.stride);

        KeyFinder f(_config.nextKey, _config.endKey, _config.compression, d, _config.stride);
        f.setResultCallback(resultCallback);
        f.setStatusInterval(_config.statusInterval);
        f.setStatusCallback(statusCallback);

        f.init(false);

        if (!_config.targetsFile.empty())
            f.setTargets(_config.targetsFile);
        else
            f.setTargets(_config.targets);

        f.run();

        if (g_found.load()) {
            Logger::log(LogLevel::Info, "Target found. Stopping.");
            delete d;
            return 0;
        }

        delete d;
    }
    catch (KeySearchException ex) {
        Logger::log(LogLevel::Info, "Error: " + ex.msg);
        return 1;
    }
    catch (std::exception& ex) {
        Logger::log(LogLevel::Info, std::string("Exception: ") + ex.what());
        return 1;
    }

    return 0;
}



/**
 * Parses a string in the form of x/y
 */
bool parseShare(const std::string& s, uint32_t& idx, uint32_t& total)
{
    size_t pos = s.find('/');
    if (pos == std::string::npos) {
        return false;
    }

    try {
        idx = util::parseUInt32(s.substr(0, pos));
    }
    catch (...) {
        return false;
    }

    try {
        total = util::parseUInt32(s.substr(pos + 1));
    }
    catch (...) {
        return false;
    }

    if (idx == 0 || total == 0) {
        return false;
    }

    if (idx > total) {
        return false;
    }

    return true;
}

int main(int argc, char** argv)
{
    bool optCompressed = false;
    bool optUncompressed = false;
    bool listDevices = false;
    bool optShares = false;
    bool optThreads = false;
    bool optBlocks = false;
    bool optPoints = false;

    uint32_t shareIdx = 0;
    uint32_t numShares = 0;

    // Catch --help first
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--help") {
            usage();
            return 0;
        }
    }

    // Detect devices
    try {
        _devices = DeviceManager::getDevices();

        if (_devices.size() == 0) {
            Logger::log(LogLevel::Error, "No devices available");
            return 1;
        }
    }
    catch (DeviceManager::DeviceManagerException ex) {
        Logger::log(LogLevel::Error, "Error detecting devices: " + ex.msg);
        return 1;
    }

    // Require args
    if (argc == 1) {
        usage();
        return 0;
    }

    // Command line parser setup
    CmdParse parser;
    parser.add("-d", "--device", true);
    parser.add("-t", "--threads", true);
    parser.add("-b", "--blocks", true);
    parser.add("-p", "--points", true);
    parser.add("-d", "--device", true);
    parser.add("-c", "--compressed", false);
    parser.add("-u", "--uncompressed", false);
    parser.add("", "--compression", true);
    parser.add("-i", "--in", true);
    parser.add("-o", "--out", true);
    parser.add("-f", "--follow", false);
    parser.add("", "--list-devices", false);
    parser.add("", "--keyspace", true);
    parser.add("", "--continue", true);
    parser.add("", "--share", true);
    parser.add("", "--stride", true);

    // NEW: hybrid option (-h / --hybrid)
    parser.add("-h", "--hybrid", true);

    try {
        parser.parse(argc, argv);
    }
    catch (std::string err) {
        Logger::log(LogLevel::Error, "Error: " + err);
        return 1;
    }

    std::vector<OptArg> args = parser.getArgs();

    for (unsigned int i = 0; i < args.size(); i++) {
        OptArg optArg = args[i];
        std::string opt = args[i].option;

        try {
            if (optArg.equals("-t", "--threads")) {
                _config.threads = util::parseUInt32(optArg.arg);
                optThreads = true;
            }
            else if (optArg.equals("-b", "--blocks")) {
                _config.blocks = util::parseUInt32(optArg.arg);
                optBlocks = true;
            }
            else if (optArg.equals("-p", "--points")) {
                _config.pointsPerThread = util::parseUInt32(optArg.arg);
                optPoints = true;
            }
            else if (optArg.equals("-d", "--device")) {
                _config.device = util::parseUInt32(optArg.arg);
            }
            else if (optArg.equals("-c", "--compressed")) {
                optCompressed = true;
            }
            else if (optArg.equals("-u", "--uncompressed")) {
                optUncompressed = true;
            }
            else if (optArg.equals("", "--compression")) {
                _config.compression = parseCompressionString(optArg.arg);
            }
            else if (optArg.equals("-i", "--in")) {
                _config.targetsFile = optArg.arg;
            }
            else if (optArg.equals("-o", "--out")) {
                _config.resultsFile = optArg.arg;
            }
            else if (optArg.equals("", "--list-devices")) {
                listDevices = true;
            }
            else if (optArg.equals("", "--continue")) {
                _config.checkpointFile = optArg.arg;
            }
            else if (optArg.equals("", "--keyspace")) {
                secp256k1::uint256 start;
                secp256k1::uint256 end;

                parseKeyspace(optArg.arg, start, end);

                if (start.cmp(secp256k1::N) > 0) {
                    throw std::string("argument is out of range");
                }
                if (start.isZero()) {
                    throw std::string("argument is out of range");
                }

                if (end.cmp(secp256k1::N) > 0) {
                    throw std::string("argument is out of range");
                }

                if (start.cmp(end) > 0) {
                    throw std::string("Invalid argument");
                }

                _config.startKey = start;
                _config.nextKey = start;
                _config.endKey = end;
            }
            else if (optArg.equals("", "--share")) {
                if (!parseShare(optArg.arg, shareIdx, numShares)) {
                    throw std::string("Invalid argument");
                }
                optShares = true;
            }
            else if (optArg.equals("", "--stride")) {
                try {
                    _config.stride = secp256k1::uint256(optArg.arg);
                }
                catch (...) {
                    throw std::string("invalid argument: : expected hex string");
                }

                if (_config.stride.cmp(secp256k1::N) >= 0) {
                    throw std::string("argument is out of range");
                }

                if (_config.stride.cmp(0) == 0) {
                    throw std::string("argument is out of range");
                }
            }
            else if (optArg.equals("-f", "--follow")) {
                _config.follow = true;
            }
            else if (optArg.equals("-h", "--hybrid")) {
                // parse hybrid block size (in hex or decimal). util::parseUInt64 handles decimal,
                // if you want hex support implement parseHexOrDec helper. Here we try decimal,
                // but allow 0x prefix hex via std::stoull with base detection as fallback:
                try {
                    // try parse as decimal first
                    _config.hybridStep = util::parseUInt64(optArg.arg);
                }
                catch (...) {
                    // allow hex with 0x prefix
                    std::string s = optArg.arg;
                    try {
                        uint64_t val = 0;
                        if (s.size() > 2 && (s[0] == '0') && (s[1] == 'x' || s[1] == 'X')) {
                            val = std::stoull(s.substr(2), nullptr, 16);
                        }
                        else {
                            val = std::stoull(s, nullptr, 0);
                        }
                        _config.hybridStep = val;
                    }
                    catch (...) {
                        throw std::string("invalid hybrid step argument");
                    }
                }

                if (_config.hybridStep == 0) {
                    throw std::string("hybrid step must be > 0");
                }
            }

        }
        catch (std::string err) {
            Logger::log(LogLevel::Error, "Error " + opt + ": " + err);
            return 1;
        }
    }

    if (listDevices) {
        printDeviceList(_devices);
        return 0;
    }

    // Verify device exists
    if (_config.device < 0 || _config.device >= _devices.size()) {
        Logger::log(LogLevel::Error, "device " + util::format(_config.device) + " does not exist");
        return 1;
    }

    // Parse operands (addresses)
    std::vector<std::string> ops = parser.getOperands();

    if (ops.size() == 0) {
        if (_config.targetsFile.length() == 0) {
            Logger::log(LogLevel::Error, "Missing arguments");
            usage();
            return 1;
        }
    }
    else {
        for (unsigned int i = 0; i < ops.size(); i++) {
            if (!Address::verifyAddress(ops[i])) {
                Logger::log(LogLevel::Error, "Invalid address '" + ops[i] + "'");
                return 1;
            }
            _config.targets.push_back(ops[i]);
        }
    }

    // Calculate share split if requested
    if (optShares) {
        Logger::log(LogLevel::Info, "Share " + util::format(shareIdx) + " of " + util::format(numShares));
        secp256k1::uint256 numKeys = _config.endKey - _config.nextKey + 1;

        secp256k1::uint256 diff = numKeys.mod(numShares);
        numKeys = numKeys - diff;

        secp256k1::uint256 shareSize = numKeys.div(numShares);

        secp256k1::uint256 startPos = _config.nextKey + (shareSize * (shareIdx - 1));

        if (shareIdx < numShares) {
            secp256k1::uint256 endPos = _config.nextKey + (shareSize * (shareIdx)) - 1;
            _config.endKey = endPos;
        }

        _config.nextKey = startPos;
        _config.startKey = startPos;
    }

    // compression flags
    if (optCompressed && optUncompressed) {
        _config.compression = PointCompressionType::BOTH;
    }
    else if (optCompressed) {
        _config.compression = PointCompressionType::COMPRESSED;
    }
    else if (optUncompressed) {
        _config.compression = PointCompressionType::UNCOMPRESSED;
    }

    if (_config.checkpointFile.length() > 0) {
        readCheckpointFile();
    }

    // finally call run() which handles both normal and hybrid modes
    return run();
}
