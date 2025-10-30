// clFly71.cpp
// O SEU NOVO MOTOR DE BUSCA (OpenCL) - FOCADO NA LOTERIA RRSS

#include <stdio.h>
#include <fstream>
#include <iostream>
#include <random>
#include <chrono>
#include <thread> // Para o Sleep
#include <sstream>      // Para construir as strings (stringstream)
#include <iomanip>      // Para formatar o HEX (setw, setfill)

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

// Inclui os "motores" que adicionamos (eles estão referenciados no projeto)
#include "KeyFinder.h"
#include "AddressUtil.h"
#include "util.h"
#include "secp256k1.h"
#include "CmdParse.h"
#include "Logger.h"
#include "ConfigFile.h"
#include "DeviceManager.h"

// Inclui o motor OpenCL
#include "CLKeySearchDevice.h"


// --- Variáveis Globais Essenciais ---
static std::atomic<bool> g_found(false);
static std::string g_foundLine;
static uint64_t _lastUpdate = 0;
static uint64_t _startTime = 0;

// Configuração da nossa corrida
struct RunConfig {
    secp256k1::uint256 startKey;
    secp256k1::uint256 endKey;
    uint64_t hybridStep; // O tamanho do "S" (1 trilhão)
    int compression;
    std::vector<std::string> targets;
    int device;
    unsigned int threads;
    unsigned int blocks;
    unsigned int pointsPerThread;
    std::string resultsFile;
    secp256k1::uint256 stride; // Stride

    RunConfig() :
        startKey(1),
        endKey(secp256k1::N - 1),
        hybridStep(0),
        compression(PointCompressionType::COMPRESSED),
        device(0),
        threads(0),
        blocks(0),
        pointsPerThread(0),
        stride(1) {
    } // Stride inicializado
};

static RunConfig _config;
static std::vector<DeviceManager::DeviceInfo> _devices;

// --- FUNÇÕES QUE FALTAVAM (O CONSERTO) ---
// (Eu apaguei isso antes. Foi mal.)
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
// --- FIM DO CONSERTO ---


// --- Callbacks Essenciais (Copiados do main.cpp original) ---

// (A SUA FUNÇÃO ÉPICA DE "FOUND!")
void resultCallback(KeySearchResult info)
{
    std::string line = info.address + " " +
        info.privateKey.toString(16) + " " +
        info.publicKey.toString(info.compressed);

    std::string outFile = _config.resultsFile.length() ? _config.resultsFile : "found.txt";
    util::appendToFile(outFile, line);

#ifdef _WIN32
    system("cls");
#else
    system("clear");
#endif
    printf("\n\n");
    printf("\033[1;32m"); // Verde brilhante
    printf("████████████████████████████████████████████████████████████████████\n");
    printf("█                     _ _     ___ _     _   _   _                 █\n");
    printf("█                    | | |   | __(_)___| |_| |_| |                █\n");
    printf("█                    | | |   | _|| / -_)  _| ' \\ |                █\n");
    printf("█                    |_|_|   |_| |_\\___|\\__|\\_||_|                █\n");
    printf("█                          ACHAMOS A CHAVE!                       █\n");
    printf("████████████████████████████████████████████████████████████████████\n");
    printf("\033[0m"); // Reset cor
    printf("\n");
    for (int i = 0; i < 5; i++) {
        printf("\033[1;33m*** KEY FOUND! KEY FOUND! KEY FOUND! ***\033[0m\n");
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        printf("\033[1;31m*** KEY FOUND! KEY FOUND! KEY FOUND! ***\033[0m\n");
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    printf("\n");
    printf("\033[1;36m"); // Ciano brilhante
    printf("╔══════════════════════════════════════════════════════════════════╗\n");
    printf("║                           RESULTADO FINAL                        ║\n");
    printf("╚══════════════════════════════════════════════════════════════════╝\n");
    printf("\033[0m");
    printf("\n");
    printf("\033[1;37m📍 Address:\033[0m\n");
    printf("    \033[1;32m%s\033[0m\n\n", info.address.c_str());
    printf("\033[1;37m🔑 Private Key:\033[0m\n");
    printf("    \033[1;33m%s\033[0m\n\n", info.privateKey.toString(16).c_str());
    printf("\033[1;37m🔓 Public Key:\033[0m\n");
    printf("    \033[1;35m%s\033[0m\n\n", info.publicKey.toString(info.compressed).c_str());

    Logger::log(LogLevel::Info, "Found key for address '" + info.address + "'.");
    g_found = true;
    g_foundLine = line;
    exit(0); // Para tudo
}

void statusCallback(KeySearchStatus info)
{
    // Formatação da velocidade
    std::string speedStr = util::format("%.2f", info.speed) + " MKey/s";

    // Formatação do total (dentro do bloco atual)
    std::string totalStr = "(" + util::formatThousands(info.total) + " total)";

    // Formatação do tempo (desde o início do bloco atual)
    std::string timeStr = "[" + util::formatSeconds((unsigned int)((info.totalTime) / 1000)) + "]";

    // Formatação da memória
    std::string usedMemStr = util::format((info.deviceMemory - info.freeMemory) / (1024 * 1024));
    std::string totalMemStr = util::format(info.deviceMemory / (1024 * 1024));

    // Formatação dos alvos
    std::string targetStr = util::format(info.targets) + " target" + (info.targets > 1 ? "s" : "");

    // Formatação do nome do device
    std::string devName = info.deviceName.substr(0, 16);
    devName += std::string(16 - devName.length(), ' ');

    // --- NOSSA NOVA LINHA VERBOSE ---
    // Pega a próxima chave que a GPU vai começar a processar (é uma aproximação)
    // e formata em hexadecimal com 18 dígitos (o tamanho do nosso R+S)
    std::stringstream ss_key;
    ss_key << std::hex << std::setfill('0') << std::setw(18) << info.nextKey.toString(16);
    std::string currentKeyApprox = ss_key.str();
    // --- FIM DA NOVA LINHA ---

    // Imprime tudo na mesma linha (o \r no início faz ele sobrescrever)
    // Adicionamos o currentKeyApprox no final
    printf("\r%s %s / %sMB | %s %s %s %s |~ %s",
        devName.c_str(),
        usedMemStr.c_str(),
        totalMemStr.c_str(),
        targetStr.c_str(),
        speedStr.c_str(),
        totalStr.c_str(),
        timeStr.c_str(),
        currentKeyApprox.c_str() // <-- A CHAVE APROXIMADA
    );

    // Garante que a linha seja exibida imediatamente
    fflush(stdout);
}

// Funções de setup (mínimas necessárias)
bool parseKeyspace(const std::string& s, secp256k1::uint256& start, secp256k1::uint256& end) {
    size_t pos = s.find(':');
    if (pos == std::string::npos) return false; // Modo RRSS requer START:END
    start = secp256k1::uint256(s.substr(0, pos));
    end = secp256k1::uint256(s.substr(pos + 1));
    return start.cmp(end) <= 0;
}

// getDeviceContext FOI MOVIDO para DEPOIS do getDefaultParameters
KeySearchDevice* getDeviceContext(DeviceManager::DeviceInfo& device, int blocks, int threads, int pointsPerThread) {
#ifdef BUILD_OPENCL
    if (device.type == DeviceManager::DeviceType::OpenCL) {
        return new CLKeySearchDevice(device.physicalId, threads, pointsPerThread, blocks);
    }
#endif
    return NULL; // Não suporta CUDA neste build, etc.
}

// --- A FUNÇÃO 'RUN' DA LOTERIA (O CORAÇÃO DO clFly71) ---

int run()
{
    Logger::log(LogLevel::Info, "clFly71 Engine Starting...");
    Logger::log(LogLevel::Info, "Target: " + _config.targets[0]);
    Logger::log(LogLevel::Info, "Keyspace: " + _config.startKey.toString() + " to " + _config.endKey.toString());
    Logger::log(LogLevel::Info, "Block Size (S): " + secp256k1::uint256(_config.hybridStep).toString(16));

    try {
        _lastUpdate = util::getSystemTime();
        _startTime = util::getSystemTime();

        // Pega parâmetros da placa (AGORA VAI FUNCIONAR)
        DeviceParameters params = getDefaultParameters(_devices[_config.device]);
        if (_config.blocks == 0)      _config.blocks = params.blocks;
        if (_config.threads == 0)     _config.threads = params.threads;
        if (_config.pointsPerThread == 0) _config.pointsPerThread = params.pointsPerThread;

        // Cria o motor OpenCL
        KeySearchDevice* d = getDeviceContext(_devices[_config.device], _config.blocks, _config.threads, _config.pointsPerThread);
        if (!d) {
            Logger::log(LogLevel::Error, "Failed to create OpenCL device context");
            return 1;
        }

        // --- LÓGICA DA LOTERIA RRSS ---
        Logger::log(LogLevel::Info, "Hybrid Lottery Mode enabled.");

        std::random_device rd;
        std::mt19937_64 rng(rd());

        // Pega o range de "R" (CEPs)
        secp256k1::uint256 R_start = secp256k1::uint256("0x40000000");
        secp256k1::uint256 R_end = secp256k1::uint256("0x7FFFFFFF");
        secp256k1::uint256 R_range = (R_end - R_start) + 1;

        secp256k1::uint256 S_bloco_size = secp256k1::uint256(_config.hybridStep);
        std::uniform_int_distribution<uint64_t> dist_R_offset(0, R_range.toUint64());

        while (true) {

            // --- SORTEIO DA LOTERIA ---
            secp256k1::uint256 R_offset(dist_R_offset(rng));
            secp256k1::uint256 R_aleatorio = R_start + R_offset;
            secp256k1::uint256 randomStart = R_aleatorio * S_bloco_size;

            if (randomStart.cmp(_config.startKey) < 0) randomStart = _config.startKey;
            secp256k1::uint256 randomEnd = randomStart + (S_bloco_size - 1);
            if (randomEnd.cmp(_config.endKey) > 0) randomEnd = _config.endKey;
            if (randomStart.cmp(randomEnd) >= 0) continue;

            Logger::log(LogLevel::Info, "Hybrid Lottery Jump: R=" + R_aleatorio.toString(16) + " (Block: " + randomStart.toString(16) + ")");

            // >>> O "LAG" OBRIGATÓRIO (1 segundo) <<<
            d->init(randomStart, _config.compression, _config.stride);

            KeyFinder f(randomStart, randomEnd, _config.compression, d, _config.stride);
            f.setResultCallback(resultCallback);
            f.setStatusInterval(1000); // 1 segundo
            f.setStatusCallback(statusCallback);
            f.setTargets(_config.targets);
            f.init(false);
            f.run(); // <-- A GPU vai rodar por 2.5 horas

            if (g_found.load()) {
                Logger::log(LogLevel::Info, "Target found. Stopping.");
                break;
            }
        } // Fim do while(true)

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


// --- O 'MAIN' DO clFly71 (O INÍCIO) ---
int main(int argc, char** argv)
{
    // Detecta devices OpenCL
    try {
        _devices = DeviceManager::getDevices();
        if (_devices.size() == 0) {
            Logger::log(LogLevel::Error, "No OpenCL devices available");
            return 1;
        }
    }
    catch (DeviceManager::DeviceManagerException ex) {
        Logger::log(LogLevel::Error, "Error detecting devices: " + ex.msg);
        return 1;
    }

    // Parser de linha de comando
    CmdParse parser;
    parser.add("-d", "--device", true);
    parser.add("-t", "--threads", true);
    parser.add("-b", "--blocks", true);
    parser.add("-p", "--points", true);
    parser.add("", "--keyspace", true);
    parser.add("-h", "--hybrid", true); // OBRIGATÓRIO para nós
    parser.add("-o", "--out", true);
    parser.add("", "--stride", true); // Adicionado Stride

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
        try {
            if (optArg.equals("-t", "--threads")) {
                _config.threads = util::parseUInt32(optArg.arg);
            }
            else if (optArg.equals("-b", "--blocks")) {
                _config.blocks = util::parseUInt32(optArg.arg);
            }
            else if (optArg.equals("-p", "--points")) {
                _config.pointsPerThread = util::parseUInt32(optArg.arg);
            }
            else if (optArg.equals("-d", "--device")) {
                _config.device = util::parseUInt32(optArg.arg);
            }
            else if (optArg.equals("-o", "--out")) {
                _config.resultsFile = optArg.arg;
            }
            else if (optArg.equals("", "--keyspace")) {
                if (!parseKeyspace(optArg.arg, _config.startKey, _config.endKey)) {
                    throw std::string("Invalid keyspace format. Must be START:END");
                }
            }
            else if (optArg.equals("-h", "--hybrid")) {
                try {
                    _config.hybridStep = std::stoull(optArg.arg, nullptr, 0); // Aceita hex (0x) ou dec
                }
                catch (...) {
                    throw std::string("invalid hybrid step argument");
                }
                if (_config.hybridStep == 0) {
                    throw std::string("hybrid step must be > 0");
                }
            }
            else if (optArg.equals("", "--stride")) { // Adicionado Stride
                try {
                    _config.stride = secp256k1::uint256(optArg.arg);
                }
                catch (...) {
                    throw std::string("invalid argument: : expected hex string");
                }
            }
        }
        catch (std::string err) {
            Logger::log(LogLevel::Error, "Error " + optArg.option + ": " + err);
            return 1;
        }
    }

    // Pega o endereço (o último argumento)
    std::vector<std::string> ops = parser.getOperands();
    if (ops.size() == 0) {
        Logger::log(LogLevel::Error, "Missing target address");
        return 1;
    }
    if (!Address::verifyAddress(ops[0])) {
        Logger::log(LogLevel::Error, "Invalid address '" + ops[0] + "'");
        return 1;
    }
    _config.targets.push_back(ops[0]);

    // Validações
    if (_config.hybridStep == 0) {
        Logger::log(LogLevel::Error, "Error: -h (hybridStep) is MANDATORY for clFly71.");
        return 1;
    }
    if (_config.startKey.isZero() || _config.endKey.isZero()) {
        Logger::log(LogLevel::Error, "Error: --keyspace START:END is MANDATORY.");
        return 1;
    }

    // Chama o 'run' da Loteria
    return run();
}