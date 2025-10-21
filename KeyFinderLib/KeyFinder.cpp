#include <fstream>
#include <iostream>


#include "KeyFinder.h"
#include "util.h"
#include "AddressUtil.h"

#include "Logger.h"


void KeyFinder::defaultResultCallback(KeySearchResult result)
{
	// Do nothing
}

void KeyFinder::defaultStatusCallback(KeySearchStatus status)
{
	// Do nothing
}

KeyFinder::KeyFinder(const secp256k1::uint256 &startKey, const secp256k1::uint256 &endKey, int compression, KeySearchDevice* device, const secp256k1::uint256 &stride)
{
	_total = 0;
	_statusInterval = 1000;
	_device = device;

	_compression = compression;

    _startKey = startKey;

    _endKey = endKey;

	_statusCallback = NULL;

	_resultCallback = NULL;

    _iterCount = 0;

    _stride = stride;
}

KeyFinder::~KeyFinder()
{
}

void KeyFinder::setTargets(std::vector<std::string> &targets)
{
	if(targets.size() == 0) {
		throw KeySearchException("Requires at least 1 target");
	}

	_targets.clear();

	// Convert each address from base58 encoded form to a 160-bit integer
	for(unsigned int i = 0; i < targets.size(); i++) {

		if(!Address::verifyAddress(targets[i])) {
			throw KeySearchException("Invalid address '" + targets[i] + "'");
		}

		KeySearchTarget t;

		Base58::toHash160(targets[i], t.value);

		_targets.insert(t);
	}

    _device->setTargets(_targets);
}

void KeyFinder::setTargets(std::string targetsFile)
{
	std::ifstream inFile(targetsFile.c_str());

	if(!inFile.is_open()) {
		Logger::log(LogLevel::Error, "Unable to open '" + targetsFile + "'");
		throw KeySearchException();
	}

	_targets.clear();

	std::string line;
	Logger::log(LogLevel::Info, "Loading addresses from '" + targetsFile + "'");
	while(std::getline(inFile, line)) {
		util::removeNewline(line);
        line = util::trim(line);

		if(line.length() > 0) {
			if(!Address::verifyAddress(line)) {
				Logger::log(LogLevel::Error, "Invalid address '" + line + "'");
				throw KeySearchException();
			}

			KeySearchTarget t;

			Base58::toHash160(line, t.value);

			_targets.insert(t);
		}
	}
	Logger::log(LogLevel::Info, util::formatThousands(_targets.size()) + " addresses loaded ("
		+ util::format("%.1f", (double)(sizeof(KeySearchTarget) * _targets.size()) / (double)(1024 * 1024)) + "MB)");

    _device->setTargets(_targets);
}


void KeyFinder::setResultCallback(void(*callback)(KeySearchResult))
{
	_resultCallback = callback;
}

void KeyFinder::setStatusCallback(void(*callback)(KeySearchStatus))
{
	_statusCallback = callback;
}

void KeyFinder::setStatusInterval(uint64_t interval)
{
	_statusInterval = interval;
}

void KeyFinder::setTargetsOnDevice()
{
	// Set the target in constant memory
	std::vector<struct hash160> targets;

	for(std::set<KeySearchTarget>::iterator i = _targets.begin(); i != _targets.end(); ++i) {
		targets.push_back(hash160((*i).value));
	}

    _device->setTargets(_targets);
}

void KeyFinder::init(bool reinitDevice)
{
    Logger::log(LogLevel::Info, "KeyFinder init: start=" + _startKey.toString(16) + " end=" + _endKey.toString(16));

    _nextKey = _startKey;
    _total = 0;
    _iterCount = 0;

    if (reinitDevice) {
        _device->init(_nextKey, _compression, _stride);
    }
    else {
        // Modo híbrido: apenas reposiciona
        _device->setStartKey(_nextKey);
    }

    _nextKeyBase = _device->getNextKey();
    _initTimestamp = util::getSystemTime();
}



void KeyFinder::stop()
{
	_running = false;
}

void KeyFinder::removeTargetFromList(const unsigned int hash[5])
{
	KeySearchTarget t(hash);

	_targets.erase(t);
}

bool KeyFinder::isTargetInList(const unsigned int hash[5])
{
	KeySearchTarget t(hash);
	return _targets.find(t) != _targets.end();
}


void KeyFinder::run()
{
    // Quantas keys o device processa por iteração (estável para o kernel).
    const uint64_t pointsPerIteration = _device->keysPerStep();

    // Tamanho do mini-range (end - start + 1).
    // span >= 1; no híbrido é exatamente o tamanho do bloco.
    secp256k1::uint256 span = (_endKey - _startKey) + secp256k1::uint256(1);

    // Progresso real: acumulamos o número de chaves processadas, independentemente do que o device reporta como "nextKey".
    secp256k1::uint256 processed(0);

    _running = true;

    util::Timer timer;
    timer.start();

    _totalTime = 0;
    uint64_t prevIterCount = 0;
    _iterCount = 0;
    _total = 0;

    // Parâmetros do status
    if (_statusInterval == 0) _statusInterval = 1000; // 1s padrão

    while (_running) {

        // 1) Executa uma iteração de busca na GPU/CL
        _device->doStep();
        _iterCount++;

        // 2) Contabiliza as keys processadas nesta iteração
        //    (não dependemos de getNextKey()).
        processed = processed + secp256k1::uint256(pointsPerIteration);

        // 3) Atualização periódica de status (usa 'processed' como total)
        uint64_t t = timer.getTime();
        if (t >= _statusInterval) {
            KeySearchStatus info;

            // Avanço desde o último status, em keys
            uint64_t itersDelta = (_iterCount - prevIterCount);
            uint64_t keysDelta = itersDelta * pointsPerIteration;

            // Total desde o início (em uint64 para imprimir; no híbrido cabe tranquilo)
            // Nota: se quiser total 256-bit, teria que formatar manualmente, mas para blocos até ~1e12 é ok.
            // _total é apenas para mostrar, não para controle de parada.
            _total += keysDelta;

            double seconds = (double)t / 1000.0;
            info.speed = (seconds > 0.0) ? ((double)keysDelta / seconds) / 1e6 : 0.0; // MKey/s
            info.total = _total;
            info.totalTime = _totalTime;

            uint64_t freeMem = 0, totalMem = 0;
            _device->getMemoryInfo(freeMem, totalMem);
            info.freeMemory = freeMem;
            info.deviceMemory = totalMem;
            info.deviceName = _device->getDeviceName();
            info.targets = _targets.size();

            // nextKey aqui é só informativo (não usamos p/ parada)
            info.nextKey = getNextKey();

            if (_statusCallback) _statusCallback(info);

            timer.start();
            prevIterCount = _iterCount;
            _totalTime += t;
        }

        // 4) Coleta resultados encontrados (se houver)
        std::vector<KeySearchResult> results;
        int found = _device->getResults(results);
        if (found > 0) {
            for (unsigned int i = 0; i < results.size(); i++) {
                KeySearchResult info;
                info.privateKey = results[i].privateKey;
                info.publicKey = results[i].publicKey;
                info.compressed = results[i].compressed;
                info.address = Address::fromPublicKey(results[i].publicKey, results[i].compressed);

                if (_resultCallback) {
                    _resultCallback(info);
                }
                else {
                    Logger::log(LogLevel::Info, "Found: " + info.address + " (no result callback set)");
                }
            }
            for (unsigned int i = 0; i < results.size(); i++) {
                removeTargetFromList(results[i].hash);
            }
        }

        // 5) Se não restam targets, encerra
        if (_targets.size() == 0) {
            Logger::log(LogLevel::Info, "No targets remaining");
            _running = false;
            break;
        }

        // 6) Critério REAL de término do mini-range:
        //    parar quando 'processed' >= 'span'.
        if (processed.cmp(span) >= 0) {
            Logger::log(LogLevel::Info, "Hybrid block completed (end of mini-range)");
            _running = false;
            break;
        }

        // continua...
    }

    // Log final
    Logger::log(
        LogLevel::Info,
        "KeyFinder stopped. Total keys processed: " + util::formatThousands(_total)
    );
}




secp256k1::uint256 KeyFinder::getNextKey()
{
    return _device->getNextKey();
}