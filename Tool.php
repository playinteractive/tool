<?php
/**
 * @author    Salvador Baqués <salva@email5.org>
 * @link      https://stage.work
 * @copyright 2017 Stage Framework
 * @package   https://github.com/playinteractive
 */

/*
╔═══════════════════════════════════════════════════════════════════════════
║  STAGE ~ TOOLS ≡ tool.php
╠═══════════════════════════════════════════════════════════════════════════
║
*/

namespace Stage;

use SimpleXMLElement;

class Tool
{
    # APP

    public static function app($pathname = false) 
    {
        global $app;

        return self::path([$app['vhost'] ?? $app['address'], ...is_array($pathname) ? $pathname : [$pathname]], $_ENV['PATH_APP']);
    }

    # ASSET

    public static function asset($name = false, $base = false, $host = true, $version = false)
    {
        global $template, $app;

        $name = ($name === null || $name === true) ? false : (is_array($name) ? trim(implode('/', $name), '/') : trim($name, '/'));

        $host = is_string($host) && in_array(strtolower((string)parse_url($host, PHP_URL_SCHEME)), ['http','https'], true) ? $host : true;

        $parts = ($base === null || (is_bool($base) && is_string($host))) ? [] : ($base === true ? [$_ENV['STORAGE']] : ($base === false ? (isset($template['namespace']) ? [$_ENV['TEMPLATE'], $template['namespace']] : [$_ENV['STORAGE']]) : (($b = trim(is_array($base) ? implode('/', $base) : (string)$base, '/')) ? [$b] : [])));

        $host = ($host === true && $base !== null) ? (($base === false && isset($template['storage'])) ? ($template['storage'] ?? true) : (SCHEME . (($app['www'] ?? false) ? 'www.' : false) . ($app['vhost'] ?? $app['address'] ?? HOST))) : $host;

        return self::url([...$parts, ...($name ? [$name] : [])], ($version && $name) ? (is_file($p = join(DIRECTORY_SEPARATOR, [(is_string($version) ? $version : ($_ENV['PATH_PUBLIC'] ?? $_SERVER['DOCUMENT_ROOT'])), ...$parts, $name])) ? filemtime($p) : null) : null, $host, vhost:false);
    }

    # BENCHMARK

    public static function benchmark()
    {
        print_r(['memory_final' => number_format(memory_get_usage()), 'memory_initial' => number_format(USAGE['memory']), 'memory_peak' => number_format(memory_get_peak_usage()), 'time' => number_format((microtime(true) - USAGE['time']), 3)]);
    }

    # BYTES

    public static function bytes($bytes, $precision = 1, $binary = false)
    {
        if (!is_numeric($bytes)) return $bytes;

        $base = $binary ? 1024 : 1000;

        $units = $binary ? ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'] : ['B', 'kB', 'MB', 'GB', 'TB', 'PB'];

        $bytes = max(0, (float)$bytes);

        $pow = (int) min(floor(log(max(1, $bytes), $base)), count($units) - 1);

        return round($bytes / pow($base, $pow), $precision) . ' ' . $units[$pow];
    }

    # BOOT

    public static function bootstrap($errorHandler)
    {
        define('CLI', self::CLI());
        define('OS', PHP_OS_FAMILY);

        if (!CLI) {

            define('HOST', strtolower((string)(idn_to_utf8($_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME']) ?: ($_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME']))));
            define('PATH', ltrim(trim(rawurldecode((string)parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH)), '/'), '@'));
            define('QUERY', rawurldecode((string)parse_url((string)$_SERVER['REQUEST_URI'], PHP_URL_QUERY)));
            define('PROTOCOL', self::https() ? 'https' : 'http');
            define('SCHEME', PROTOCOL . '://');
        }

        global $VAR;

        $VAR = is_file($f = self::path([$_ENV['VAR'], $_ENV['LANGUAGE']])) ? require $f : require self::path([$_ENV['VAR'], 'default']);

        if (file_exists(self::path('.maintenance'))) {

            if (CLI) die(503);

            self::status(503);

            exit(require self::path([$_ENV['HTDOCS'], $_ENV['MAINTENANCE']]));
        }

        if (!empty($_ENV['LOGGER_ERROR'])) {

            $errorHandler->setLogger(function ($level, $message, $context) use ($VAR) {

                file_put_contents(

                    self::path($_ENV['LOG'], $_ENV['PATH_LOG']),

                    sprintf("[%s] %s: %s\n%s: %s\n%s: %s\n\n", date('Y-m-d H:i:s'), $VAR['log']['level'], $level, $VAR['log']['message'], $message, $VAR['log']['context'], json_encode($context, JSON_PRETTY_PRINT)),

                    FILE_APPEND | LOCK_EX
                );
            });
        }
    }

    # CLI

    public static function CLI()
    {
        return php_sapi_name() === 'cli' || defined('STDIN') || array_key_exists('SHELL', $_ENV) || (empty($_SERVER['REMOTE_ADDR']) && !isset($_SERVER['HTTP_USER_AGENT']) && !empty($_SERVER['argv'])) || !isset($_SERVER['REQUEST_METHOD']);
    }

    # CMD

    public static function cmd(array $args = [], bool $stderr = true): string
    {
        $cmd = 'php src/stage ';

        if ($args) $cmd .= implode(' ', array_map('escapeshellarg', $args));

        if ($stderr) $cmd .= ' 2>&1';

        return $cmd;
    }

    # DISPATCH

    public static function dispatch($data, $response = MIME['json'], $api = 'rest', $code = false)
    {
        $response = $response === MIME['xml'] ? MIME['xml'] : MIME['json'];

        if ($code) self::status($code);

        header('Content-Type: ' . $response . '; charset=' . ini_get('default_charset'));

        header('X-Framework: ' . $_ENV['BUILD']);

        switch (strtolower($api)) {

            case 'graphql':

                return self::formatGraphQLData($data, $response);

            case 'soap':

                return self::formatSOAPData($data, $response);

            case 'rest':

                default:

                    if ($response === MIME['xml']) {

                        if (!is_array($data)) $data = ['response' => $data];

                        $firstKey = key($data);

                        $xmlData = new SimpleXMLElement("<$firstKey/>");

                        return '<?xml version="1.0" encoding="' . ini_get('default_charset') . '"?>' . PHP_EOL . preg_replace('/<\?xml.*?\?>\s*/', '', self::arrayToXml($data[$firstKey], $xmlData)->asXML());

                    } else {

                        return is_array($data) ? json_encode($data) : json_encode(['response' => $data]);
                    }
        }
    }

    private static function arrayToXml($data, &$xmlData)
    {
        if (!is_array($data)) {

            $xmlData[0] = htmlspecialchars($data);

            return $xmlData;
        }

        foreach ($data as $key => $value) {

            if (!is_numeric($key)) {

                $key = preg_replace('/[^a-z0-9_]/i', '_', $key);

            } else {

                $key = 'item' . $key;
            }

            if (is_array($value)) {

                $subnode = $xmlData->addChild($key);

                self::arrayToXml($value, $subnode);

            } else {

                $xmlData->addChild($key, htmlspecialchars($value));
            }
        }

    return $xmlData;
    }

    private static function formatGraphQLData($data, $response = MIME['json'])
    {
        $respond = [];

        if (isset($data['errors'])) $respond['errors'] = $data['errors'];

        if (isset($data['data'])) {

            $respond['data'] = $data['data'];

        } else {

            $respond['data'] = $data;
        }

        if (strtolower($response) === MIME['xml']) {

            $xmlData = new SimpleXMLElement('<graphql/>');

            self::arrayToXml($respond, $xmlData);

            return '<?xml version="1.0" encoding="' . ini_get('default_charset') . '"?>' . PHP_EOL . preg_replace('/<\?xml.*?\?>\s*/', '', $xmlData->asXML());
        }

    return json_encode($respond);
    }

    private static function formatSOAPData($data, $response = MIME['xml'])
    {
        if (strtolower($response) === MIME['json']) {

            $respond = ['SOAP-ENV:Envelope' => ['SOAP-ENV:Body' => $data]];

            return json_encode($respond);
        }

        $xmlData = new SimpleXMLElement('<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"/>');

        $body = $xmlData->addChild('SOAP-ENV:Body');

        if (!is_array($data)) $data = ['response' => $data];

        self::arrayToXml($data, $body);

        return '<?xml version="1.0" encoding="' . ini_get('default_charset') . '"?>' . PHP_EOL . preg_replace('/<\?xml.*?\?>\s*/', '', $xmlData->asXML());
    }

    # ENCODE

    public static function encode($value, ?int $flags = null, bool $json = false, bool $throw = true, bool $pretty = false): string
    {
        if ($json) return (string)json_encode($value, ($flags ?? (JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)) | JSON_HEX_TAG | ($throw ? JSON_THROW_ON_ERROR : JSON_INVALID_UTF8_SUBSTITUTE) | ($pretty ? JSON_PRETTY_PRINT : 0));

        return htmlspecialchars((string)$value, $flags ?? ENT_QUOTES, ini_get('default_charset'));
    }

    # FORM

    public static function form($options = [])
    {
        global $notify, $CSRF;

        $notify = ($notify ?? []) + ['notyf' => true, 'ajax' => true];

        if (!is_array($options)) $options = ['action' => $options];

        return 'action="' . self::url($options['action'] ?? true, query:false) . '"' . ' method="post"' . (!empty($options['multipart']) ? ' enctype="multipart/form-data"' : '') . (!empty($CSRF) && (!isset($options['csrf']) || $options['csrf'] !== false) ? ' data-stage-csrf="' . $CSRF . '"' : '') . ' data-stage-form="1"';
    }

    # HTTPS

    public static function https()
    {
        return ((!empty($_SERVER['REQUEST_SCHEME']) && strtolower($_SERVER['REQUEST_SCHEME']) === 'https') || (!empty($_SERVER['HTTPS']) && (strtolower($_SERVER['HTTPS']) === 'on' || $_SERVER['HTTPS'] == 1)) || (!empty($_SERVER['SERVER_PORT']) && (int)$_SERVER['SERVER_PORT'] === 443) || (!empty($_ENV['PROXY']) && ((!empty($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower($_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https') || (!empty($_SERVER['HTTP_FRONT_END_HTTPS']) && (strtolower($_SERVER['HTTP_FRONT_END_HTTPS']) === 'on' || $_SERVER['HTTP_FRONT_END_HTTPS'] == 1)))));
    }

    # INPUT

    public static function input()
    {
        if (isset($_SERVER['CONTENT_TYPE'])) {

            if (stripos($_SERVER['CONTENT_TYPE'], MIME['json']) !== false) {

                return self::JsonInput();

            } elseif (stripos($_SERVER['CONTENT_TYPE'], 'application/x-www-form-urlencoded') !== false || stripos($_SERVER['CONTENT_TYPE'], 'multipart/form-data') !== false) {

                return self::FormData();
            }
        }

        return false;
    }

    private static function FormData()
    {
        return filter_input_array(INPUT_POST, FILTER_UNSAFE_RAW) ?: $_POST;
    }

    private static function JsonInput()
    {
        $json = json_decode(file_get_contents('php://input'), true);

        return (json_last_error() === JSON_ERROR_NONE && is_array($json)) ? $json : false;
    }

    # MAIL

    public static function mail($to, $subject, $body)
    {
        global $transport;

        $mailer = new \Swift_Mailer($transport);

        $message = (new \Swift_Message($subject))->setFrom(['log@' . gethostname() => 'Error Logger'])->setTo([$to])->setBody($body, 'text/plain');

        return $mailer->send($message);
    }

    # NUMBER

    public static function number($n, $precision = 1)
    {
        if (!is_numeric($n)) return $n;

        $n = (float)$n;

        if ($n >= 1000000000) return round($n / 1000000000, $precision) . 'B';
        if ($n >= 1000000) return round($n / 1000000, $precision) . 'M';
        if ($n >= 1000) return round($n / 1000, $precision) . 'K';

        return (string)$n;
    }

    # PATH

    public static function path($pathname = false, $basepath = false)
    {
        return realpath(join(DIRECTORY_SEPARATOR, [$basepath ?: $_SERVER['SRC'], is_array($pathname) ? join(DIRECTORY_SEPARATOR, $pathname) : $pathname]));
    }

    # REDIRECT

    public static function redirect($address = false, $code = 301)
    {
        exit(header('Location:' . (filter_var($address, FILTER_VALIDATE_URL) ? $address : (filter_var($decoded = base64_decode($address), FILTER_VALIDATE_URL) ? $decoded : self::url($address ?? null))), true, in_array($code, [301, 302, 307, 308]) ? $code : 301));
    }

    # RESPOND

    public static function respond(string $message, string $type, ?string $redirect = null)
    {
        if (RESPONSE === MIME['json']) exit(json_encode(['notify' => ['type' => $type, 'message' => $message], 'redirect' => filter_var($redirect, FILTER_VALIDATE_URL) ? $redirect : null]));

        exit(header('Location:' . self::url(query:true, combine:[CALL['notify'] => base64_encode(json_encode(['type' => $type, 'message' => $message]))])));
    }

    # ROBOTS

    public static function robots(string $value = 'noindex, noarchive')
    {
        header('X-Robots-Tag: ' . $value);
    }

    # SANITIZE

    public static function sanitize($string, $db = false)
    {
        return $db ? $db->real_escape_string(trim(strip_tags($string))) : trim(strip_tags($string));
    }

    # SANITIZE URL

    public static function sanitizeURL($string, $lower = true, $separator = '-', $replace = false)
    {
        return trim(preg_replace('/'.preg_quote($separator, '/').'+/', $separator, str_replace(' ', $separator, trim(preg_replace('/\s\s+/', ' ', str_replace($replace ?: ['"', '<', '>', '\\', '|', '{', '}', '^', '#', '$', '%', '&', '*', '=', '[', ']', '!', '?', ':', ';', '´', '`', '~', '(',')', "'", '/', ',', '.', '+', '@'], '', $lower ? mb_strtolower($string) : $string))))), $separator);
    }

    # SELECTOR

    public static function selector(string $type)
    {
        global $host, $locales, $currencies;

        $list = [];

        if ($type === 'locale' && isset($locales)) {

            foreach ($locales as $key => $value) {

                if (!is_int($key)) continue;

                $list[] = ['id' => $value['id'], 'country' => $value['country'] ?? null, 'flag' => self::asset([$_ENV['LOCAL'], LOCAL['flag'], $value['country'] ? strtolower($value['country']) . '.svg' : DEFAULT_ICON], true), 'hreflang' => $value['lang'], 'language' => $value['language'], 'name' => $value['name'], 'locale' => $value['locale'], 'url' => self::url(query:true, combine:[CALL['locale'] => $value['locale']])];
            }

        } else if ($type === 'currency' && isset($currencies)) {

            foreach ($currencies as $key => $value) {

                if (!is_int($key)) continue;

                $list[] = ['id' => $value['id'], 'name' => $value['name'] ?? $value['ticker'], 'symbol' => $value['symbol'], 'ticker' => $value['ticker'], 'url' => self::url(query:true, combine:[CALL['currency'] => strtolower($value['ticker'])])];
            }
        }

    return $list;
    }

    # STATUS CODE

    public static function status($code)
    {
        if (!in_array($code, [400, 401, 403, 404, 405, 410, 429, 500, 503])) $code = 500;

        if (in_array($code, [429, 503])) header('Retry-After: 3600');

        self::robots();

        return http_response_code($_SERVER['REDIRECT_STATUS'] = $code);
    }

    # UNSET

    public static function unset()
    {
        $vars = ['AUTH', 'CLIENT', 'CONSOLE', 'HOST', 'KERNEL', 'MIDDLEWARE', 'REST', 'ROUTE', 'DB_NAME', 'DB_PWD', 'DB_SALT', 'DB_USER', 'KEY_PVT', 'KEY_PWD', 'PRIVATE', 'READFILE', 'SMTP_PWD', 'SMTP_SERVER', 'SMTP_USER'];

        foreach ($vars as $var) {

        unset($_ENV[$var], $_SERVER[$var]);

        putenv($var);
        }
    }

    # URL

    public static function url($path = true, $query = null, $host = true, $fragment = null, $vhost = null, $combine = [])
    {
        global $app, $xhtml;

        if (($path === null || $path === false) && ($host === null || $host === false)) return is_null($query) ? false : self::query(($query === true ? QUERY : ($query === false ? rawurldecode(http_build_query(array_filter(GET ?? [], fn($key) => !in_array($key, CALL), ARRAY_FILTER_USE_KEY))) : (is_null($query) ? false : (is_array($query) ? http_build_query($query) : ltrim($query, '?'))))), $combine);

        $pv = ($vhost !== false && ($pv = ($app['alias'] ?? false)) && ($pv = trim($pv, '/'))) ? $pv : false;

        return ($url = trim(join('/', [$host === true ? SCHEME . HOST : (is_null($host) || $host === false ? false : (filter_var($phost = parse_url($host, PHP_URL_SCHEME) ? rtrim($host, '/') : str_replace(PROTOCOL, 'http', SCHEME) . rtrim($host, '/'), FILTER_VALIDATE_URL) ? $phost : false)), $path === true ? (($pv && !(trim(PATH, '/') === $pv || str_starts_with(trim(PATH, '/'), $pv . '/'))) ? $pv . '/' . trim(PATH, '/') : PATH) : (is_null($path) || $path === false ? ($pv ?: false) : (is_array($path) ? implode('/', array_filter(array_map(fn($v) => trim($v, '/'), array_values(($pv && !(isset($path[0]) && trim($path[0], '/') === $pv)) ? array_merge([$pv], $path) : $path)))) : (($pv && !(trim($path, '/') === $pv || str_starts_with(trim($path, '/'), $pv . '/'))) ? $pv . '/' . trim($path, '/') : trim($path, '/'))))]), '/') . (is_null($path) ? (is_null($host) ? (is_null($query) ? false : (self::query(($query === true ? QUERY : ($query === false ? rawurldecode(http_build_query(array_filter(GET ?? [], fn($key) => !in_array($key, CALL), ARRAY_FILTER_USE_KEY))) : (is_null($query) ? false : (is_array($query) ? http_build_query($query) : ltrim($query, '?'))))), $combine))) : (is_null($query) ? false : '/?' . (self::query(($query === true ? QUERY : ($query === false ? rawurldecode(http_build_query(array_filter(GET ?? [], fn($key) => !in_array($key, CALL), ARRAY_FILTER_USE_KEY))) : (is_null($query) ? false : (is_array($query) ? http_build_query($query) : ltrim($query, '?'))))), $combine)))) : (is_null($query) ? false : ((($fquery = (self::query(($query === true ? QUERY : ($query === false ? rawurldecode(http_build_query(array_filter(GET ?? [], fn($key) => !in_array($key, CALL), ARRAY_FILTER_USE_KEY))) : (is_null($query) ? false : (is_array($query) ? http_build_query($query) : ltrim($query, '?'))))), $combine))) ? '?' . $fquery : false)))) . $fragment) ? ($xhtml ? htmlspecialchars($url, ENT_QUOTES | ENT_XML1, ini_get('default_charset')) : $url) : ($xhtml ? htmlspecialchars((string)$url, ENT_QUOTES | ENT_XML1, ini_get('default_charset')) : (string)$url);
    }

    private static function query($query = false, $combine = [])
    {
        $q = is_string($query) ? ltrim($query, '?') : (is_null($query) || $query === false ? null : (is_array($query) ? http_build_query($query) : ltrim((string)$query, '?')));

        if ($combine === null || $combine === false || $combine === [] || $combine === array()) return ($q === null || $q === '') ? false : $q;

        $mode = 'merge';

        $payload = $combine;

        if (is_array($combine) && count($combine) === 2 && isset($combine[1]) && is_string($combine[1])) {

            $payload = $combine[0];

            $mode = strtolower($combine[1]);
        }

        else if (is_array($combine)) $mode = (array_keys($combine) === range(0, count($combine) - 1)) ? 'remove' : 'merge';

        else if (is_string($combine)) {

            $payload = $combine;

            $mode = 'merge';
        }

        if ($mode === 'append') {

            $p = is_string($payload) ? ltrim($payload, '?') : (is_array($payload) ? http_build_query($payload) : ltrim((string)$payload, '?'));

            return ($p === '' || $p === null) ? (($q === null || $q === '') ? false : $q) : (($q === null || $q === '') ? $p : $q . '&' . $p);
        }

        $base = [];

        if ($q) parse_str($q, $base);

        if ($mode === 'merge') {

            $add = [];

            if (is_string($payload)) parse_str(ltrim($payload, '?'), $add); else if (is_array($payload)) $add = $payload;

            return ($out = http_build_query(array_merge($base, $add))) === '' ? false : $out;
        }

        if ($mode === 'remove') {

            if (is_string($payload)) {

                $tmp = []; parse_str(ltrim($payload, '?'), $tmp);

                $keys = array_keys($tmp);
            }

            else if (is_array($payload)) $keys = (array_keys($payload) === range(0, count($payload) - 1)) ? $payload : array_keys($payload);

            else $keys = [$payload];

            foreach ($keys as $k) unset($base[$k]);

            return ($out = http_build_query($base)) === '' ? false : $out;
        }

        return ($q === null || $q === '') ? false : $q;
    }

    # VALIDATE TEXT

    public static function validateText($text, $db = false, $tag = false, $textarea = false, $decoration = true)
    {
        $dom = \Dom\HTMLDocument::createFromString($decoration ? (preg_replace('/\"([^<>]*?)\"(?=(?:[^>]*?(?:<|$)))/', '“\1”', str_replace(array('`', '´'), array('‘', '’'), $textarea ? $text : trim(preg_replace(array('@([\r\n])[\s]+@', '@&(nbsp|#160);@i', '/\s\s+/u'), ' ', $text))))) : ($textarea ? $text : trim(preg_replace(array('@([\r\n])[\s]+@', '@&(nbsp|#160);@i', '/\s\s+/u'), ' ', $text))), LIBXML_HTML_NOIMPLIED | LIBXML_NOERROR, 'UTF-8');

        foreach ($dom->getElementsByTagName('a') as $node) {

            $href = trim((string)$node->getAttribute('href'));

            if ($href && !$node->getAttribute('title')) $node->setAttribute('title', $href);

            foreach (iterator_to_array($node->attributes) as $attr) if (stripos($attr->nodeName, 'on') === 0) $node->removeAttribute($attr->nodeName);

            if (!$href || ((substr($href, 0, 2) === '[[' && substr($href, -2) === ']]') || (substr($href, 0, 2) === '{{' && substr($href, -2) === '}}')) || stripos($href, 'mailto:') === 0 || $href[0] === '/' || $href[0] === '#' || $href[0] === '?' || substr($href, 0, 2) === '//') continue;

            if (($s = strtolower((string)parse_url($href, PHP_URL_SCHEME)))) {

                if (!in_array($s, array('http', 'https', 'mailto', 'tel'), true)) $node->removeAttribute('href');

            } else {

                $u = 'http://' . $href;

                if (filter_var($u, FILTER_VALIDATE_URL)) $node->setAttribute('href', $u); else $node->removeAttribute('href');
            }
        }

        foreach ($dom->getElementsByTagName('img') as $node) {

            $src = trim((string)$node->getAttribute('src'));

            foreach (iterator_to_array($node->attributes) as $attr) if (stripos($attr->nodeName, 'on') === 0) $node->removeAttribute($attr->nodeName);

            if (!$src || $src[0] === '/' || substr($src, 0, 2) === '//') continue;

            if (($s = strtolower((string)parse_url($src, PHP_URL_SCHEME)))) {

                if (!in_array($s, array('http', 'https'), true)) $node->removeAttribute('src');

            } else {

                $u = 'http://' . $src;

                if (filter_var($u, FILTER_VALIDATE_URL)) $node->setAttribute('src', $u); else $node->removeAttribute('src');
            }
        }

        return $db ? $db->real_escape_string(html_entity_decode(trim(strip_tags($dom->saveHTML(), $tag)))) : html_entity_decode(trim(strip_tags($dom->saveHTML(), $tag)));
    }

    # VARIABLE

    public static function var(string $text, array $replacements = [], $encode = false): string
    {
        global $xhtml;

        $text = str_replace(array_keys($replacements), array_values($replacements), $text);

        return ($xhtml || $encode) ? self::encode($text) : $text;
    }
}