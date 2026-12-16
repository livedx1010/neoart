<?php

declare(strict_types=1);

use Bitrix\Main\Application;
use Bitrix\Main\Context;
use Bitrix\Main\Web\Json;
use WebIT\Helpers\DivisionUpdaterHelper;

// Оптимизация Битрикс: отключаем сбор статистики, проверку прав и лишние агенты
define('NO_KEEP_STATISTIC', true);
define('NOT_CHECK_PERMISSIONS', true);
define('STOP_STATISTICS', true);
define('BX_NO_ACCELERATOR_RESET', true);

require_once $_SERVER['DOCUMENT_ROOT'] . '/bitrix/modules/main/include/prolog_before.php';

header('Content-Type: application/json; charset=utf-8');

const MAX_PAYLOAD_BYTES = 5 * 1024 * 1024; // 5 MB

/**
 * Утилита для отправки JSON-ответа и корректного завершения работы Битрикс
 */
function sendJsonResponse(array $data, int $statusCode = 200): never
{
    http_response_code($statusCode);
    echo Json::encode($data);
    Application::getInstance()->terminate();
}

/**
 * Оптимизированное логирование
 */
function logToFile(mixed $message, string $logName = 'log', bool $runCleanup = false): void
{

    $safeLogName = preg_replace('/[^a-zA-Z0-9_-]/', '', $logName) ?: 'log';
    $baseDir = $_SERVER['DOCUMENT_ROOT'] . '/tools/division_update_logs/';
    $dateDir = date('Y-m-d');
    $logDir = $baseDir . $dateDir . '/';

    if (!is_dir($logDir) && !mkdir($logDir, 0755, true) && !is_dir($logDir)) {
        return;
    }

    // Очистку старых логов запускаем только один раз за запрос
    if ($runCleanup && is_dir($baseDir)) {
        $threshold = (new DateTimeImmutable('-30 days'))->setTime(0, 0);
        foreach (scandir($baseDir) ?: [] as $dir) {
            if ($dir === '.' || $dir === '..') {
                continue;
            }
            $fullPath = $baseDir . $dir;
            if (is_dir($fullPath)) {
                $dirDate = DateTimeImmutable::createFromFormat('Y-m-d', $dir);
                if ($dirDate && $dirDate < $threshold) {
                    array_map('unlink', glob($fullPath . '/*') ?: []);
                    @rmdir($fullPath);
                }
            }
        }
    }

    // Записываем раз в 1 час
    $filePath = $logDir . $safeLogName . '_' . date('H') . '.txt';
    $formattedMsg = is_scalar($message) ? (string)$message : Json::encode($message, JSON_UNESCAPED_UNICODE);
    $logEntry = sprintf("[%s] %s\n", date('Y-m-d H:i:s'), $formattedMsg);

    file_put_contents($filePath, $logEntry, FILE_APPEND | LOCK_EX);
}

// 1. Проверка HTTP-метода
$request = Context::getCurrent()->getRequest();
if (!$request->isPost()) {
    sendJsonResponse(['RESULT' => 'error', 'MESSAGE' => 'Method Not Allowed'], 405);
}

// 2. Базовая авторизация Битрикс
$expectedToken = \Bitrix\Main\Config\Option::get('main', '1c_import_token', '');
$providedToken = $request->getHeader('X-Api-Token') ?? '';
if ($expectedToken !== '' && !hash_equals($expectedToken, $providedToken)) {
    logToFile('Несанкционированная попытка доступа с IP: ' . $request->getRemoteAddress(), 'security', true);
    sendJsonResponse(['RESULT' => 'error', 'MESSAGE' => 'Unauthorized'], 401);
}

// 3. Предварительная проверка размера тела запроса по заголовку Content-Length
$contentLength = (int)($request->getHeader('Content-Length') ?? 0);
if ($contentLength > MAX_PAYLOAD_BYTES) {
    logToFile("Отклонен слишком большой запрос (Content-Length: {$contentLength} байт)", 'security', true);
    sendJsonResponse(['RESULT' => 'error', 'MESSAGE' => 'Payload Too Large'], 413);
}

// 4. Чтение потока с жестким ограничением объема 
$rawInput = file_get_contents('php://input', false, null, 0, MAX_PAYLOAD_BYTES + 1);
if ($rawInput === false || $rawInput === '') {
    sendJsonResponse(['RESULT' => 'error', 'MESSAGE' => 'Empty request body'], 400);
}

if (strlen($rawInput) > MAX_PAYLOAD_BYTES) {
    logToFile('Отклонен запрос, превышающий лимит ' . MAX_PAYLOAD_BYTES . ' байт', 'security', true);
    sendJsonResponse(['RESULT' => 'error', 'MESSAGE' => 'Payload Too Large'], 413);
}

// 5. Парсинг и валидация JSON
try {
    $arInput = Json::decode($rawInput);
} catch (\Throwable $e) {
    logToFile('Ошибка парсинга JSON: ' . $e->getMessage(), 'error', true);
    sendJsonResponse(['RESULT' => 'error', 'MESSAGE' => 'Invalid JSON'], 400);
}

if (!is_array($arInput) || empty($arInput)) {
    sendJsonResponse(['RESULT' => 'error', 'MESSAGE' => 'Expected non-empty JSON object'], 400);
}

// Логируем входящий запрос и запускаем очистку старых папок ровно 1 раз
logToFile(['входящий json' => $arInput], 'import-notifications', true);
logToFile('Интеграция началась: ' . date('d.m.Y H:i:s'));

// 6. Обработка данных с валидацией
if (!class_exists(DivisionUpdaterHelper::class)) {
    logToFile('Класс DivisionUpdaterHelper не найден', 'error');
    sendJsonResponse(['RESULT' => 'error', 'MESSAGE' => 'Internal Server Error'], 500);
}

$helper = new DivisionUpdaterHelper();
$cntAll = 0;
$errors = [];

foreach ($arInput as $login => $code) {
    if (!is_string($login) || (!is_string($code) && !is_int($code))) {
        $errors[] = 'Некорректный формат данных для одного из элементов';
        continue;
    }

    $cleanLogin = trim($login);
    $cleanCode = trim((string)$code);

    if (!preg_match('/^[a-zA-Z0-9_@.-]{1,100}$/', $cleanLogin) || !preg_match('/^[a-zA-Z0-9_-]{1,50}$/', $cleanCode)) {
        $errors[] = "Недопустимые символы в паре: {$cleanLogin}";
        continue;
    }

    try {
        $helper->addCodesBy1C([
            'UF_LOGIN' => $cleanLogin,
            'UF_CODE'  => $cleanCode,
        ]);
        $cntAll++;
        logToFile("Выгружены коды для пользователя: {$cleanLogin}");
    } catch (\Throwable $e) {
        $errors[] = "Ошибка сохранения для {$cleanLogin}";
        logToFile("Ошибка для {$cleanLogin}: " . $e->getMessage(), 'error');
    }
}

logToFile('Интеграция закончилась: ' . date('d.m.Y H:i:s'));

sendJsonResponse([
    'ALL'    => $cntAll,
    'ERRORS' => $errors,
    'RESULT' => 'success',
]);
