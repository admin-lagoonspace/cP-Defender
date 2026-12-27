<?php
/* Pulls in what it uses, rather than trusting the caller to have done
 * it. UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/ProxyRanges.php';
require_once __DIR__ . '/Database.php';

/**
 * ServerScrub — crawlers that must never be blocked.
 *
 * WHY THIS EXISTS
 * ---------------
 * FROM A LIVE SERVER. At 00:15 this product put Googlebot into csf.deny:
 *
 *     66.249.73.8 # ServerScrub - Fri Oct 30 00:15:06 2026
 *
 * Nothing stopped it. Bot Shield has a good-bot check, but it matches on the
 * USER AGENT and lives only in Bot Shield -- HttpFlood and BruteForce have no
 * concept of a good bot at all, so a crawler working through a site with dead
 * links trips the not-found threshold and is blocked outright.
 *
 * The cost is asymmetric and that is the whole argument. A blocked crawler
 * means a customer's pages quietly fall out of the search index, which they
 * discover weeks later as lost traffic and cannot attribute to anything. A
 * crawler we decline to block costs a few requests.
 *
 * WHY NOT THE USER AGENT
 * ----------------------
 * Anyone can send "Googlebot" -- scrapers do it constantly, precisely because
 * so many products allow-list on that string. Trusting it would turn this file
 * into a bypass: claim to be Googlebot, never be blocked.
 *
 * So verification is by ADDRESS, the method Google and Bing both document:
 * the reverse DNS of the address must end in the operator's domain, and a
 * forward lookup of that name must come back to the same address. The PTR
 * alone is not enough -- whoever owns an address can point its PTR anywhere,
 * so the forward lookup is what makes it an operator's claim about its own
 * name rather than an attacker's claim about someone else's.
 */

class GoodBots
{
    /**
     * Published crawler ranges, checked first so the common case needs no DNS
     * at all. Deliberately short: only ranges that are documented and stable.
     * Being absent here is not a problem, it just means the slower rDNS path
     * runs. Being WRONG here is a problem, so nothing speculative goes in.
     */
    private const CRAWLER_RANGES = [
        '66.249.64.0/19'  => 'Googlebot',
        '157.55.39.0/24'  => 'Bingbot',
        '207.46.13.0/24'  => 'Bingbot',
        '40.77.167.0/24'  => 'Bingbot',
        '204.79.197.0/24' => 'Bingbot',
        // SERV-196: OpenAI's GPTBot, the 18 prefixes of
        // https://openai.com/gptbot.json (creationTime 2026-09-22), and
        // Anthropic's ClaudeBot, trusted by the user's approval (23 Dec 2026).
        // Both were blocked by the flood guard on cleaned sites' dead spam links.
        '132.196.86.0/24'  => 'GPTBot', '172.182.202.0/25' => 'GPTBot', '172.182.207.0/25' => 'GPTBot',
        '20.125.66.80/28'  => 'GPTBot', '20.171.206.0/24'  => 'GPTBot', '20.171.207.0/24'  => 'GPTBot',
        '4.227.36.0/25'    => 'GPTBot', '52.230.152.0/24'  => 'GPTBot', '74.7.175.128/25'  => 'GPTBot',
        '74.7.227.0/25'    => 'GPTBot', '74.7.227.128/25'  => 'GPTBot', '74.7.228.0/25'    => 'GPTBot',
        '74.7.230.0/25'    => 'GPTBot', '74.7.241.0/25'    => 'GPTBot', '74.7.241.128/25'  => 'GPTBot',
        '74.7.242.0/25'    => 'GPTBot', '74.7.243.128/25'  => 'GPTBot', '74.7.244.0/25'    => 'GPTBot',
        '216.73.216.0/22'  => 'ClaudeBot',
    ];

    /** DNS verifications per run, at most (SERV-196). Each lookup is bounded at 2 s by dig. */
    public const LOOKUPS_PER_RUN = 50;
    /** Verdicts kept between runs: a confirmed crawler 6 h, a refused one 1 h. */
    public const CACHE_OK = 21600;
    public const CACHE_NO = 3600;

    /** @var array<string,?string> ip => crawler (null: not one), this run */
    private static $runMemo = [];
    private static $lookups = 0;

    /** A new run: the lookup budget starts again. The persisted cache stays. */
    public static function newRun(): void { self::$runMemo = []; self::$lookups = 0; }

    /** The published crawler ranges (CIDR list), for the WAF scanner rule's exemption. */
    public static function publishedRanges(): array { return array_keys(self::CRAWLER_RANGES); }

    /** Published range only, no DNS: the crawler, or null. */
    public static function inPublishedRange(string $ip): ?string
    {
        foreach (self::CRAWLER_RANGES as $cidr => $name) {
            if (ProxyRanges::inRange($ip, $cidr)) { return $name; }
        }
        return null;
    }


    /**
     * Is this address a verified crawler? For the counting guards: no log
     * line, ever (SERV-196: ~470 "could not block, IP is Googlebot" in a few
     * hours). Published ranges need no DNS. $lookUp: the caller has a reason
     * to spend a DNS check (HttpFlood: the request names a crawler); it is
     * forward-confirmed reverse DNS, by address only, cached between runs,
     * at most LOOKUPS_PER_RUN per run. A failed or skipped lookup is "not
     * verified": the client is counted as before.
     */
    public static function verifiedCrawler(string $ip, bool $lookUp): ?string
    {
        if (array_key_exists($ip, self::$runMemo)) { return self::$runMemo[$ip]; }
        $r = self::inPublishedRange($ip);
        if ($r !== null) { return self::$runMemo[$ip] = $r; }
        if (!$lookUp) { return null; }   // not memoised: a later request may give a reason
        $now = time();
        try {
            Database::get()->exec('CREATE TABLE IF NOT EXISTS good_bot_cache (ip TEXT PRIMARY KEY, name TEXT, checked_at INTEGER NOT NULL)');
            $c = Database::fetchOne('SELECT name, checked_at FROM good_bot_cache WHERE ip = ?', [$ip]);
            if ($c && $now - (int) $c['checked_at'] < ((string) $c['name'] !== '' ? self::CACHE_OK : self::CACHE_NO)) {
                return self::$runMemo[$ip] = ((string) $c['name'] !== '' ? (string) $c['name'] : null);
            }
        } catch (Throwable $e) {
            $c = null;
        }
        if (self::$lookups >= self::LOOKUPS_PER_RUN) { return null; }   // over budget: counted, asked again next run
        self::$lookups++;
        $name = self::verifyByDns($ip);
        try {
            Database::query('INSERT INTO good_bot_cache (ip, name, checked_at) VALUES (?, ?, ?)
                             ON CONFLICT(ip) DO UPDATE SET name = excluded.name, checked_at = excluded.checked_at', [$ip, (string) $name, $now]);
            Database::query('DELETE FROM good_bot_cache WHERE checked_at < ?', [$now - self::CACHE_OK]);
        } catch (Throwable $e) { /* the verdict still holds for this run */ }
        return self::$runMemo[$ip] = $name;
    }

    /**
     * rDNS suffix => operator. A name must END with one of these, matched on a
     * dot boundary so "notgooglebot.com" and "googlebot.com.evil.net" cannot
     * pass.
     */
    private const RDNS_SUFFIXES = [
        'googlebot.com'        => 'Googlebot',
        'google.com'           => 'Google',
        'search.msn.com'       => 'Bingbot',
        'crawl.yahoo.net'      => 'Yahoo Slurp',
        'yandex.com'           => 'YandexBot',
        'yandex.ru'            => 'YandexBot',
        'yandex.net'           => 'YandexBot',
        'baidu.com'            => 'Baiduspider',
        'duckduckgo.com'       => 'DuckDuckBot',
        'applebot.apple.com'   => 'Applebot',
    ];

    /** Answers already worked out this run. */
    private static array $memo = [];

    /**
     * Which search engine operates this address, or null.
     *
     * @return string|null e.g. "Googlebot"
     */
    public static function nameFor(string $ip): ?string
    {
        $ip = trim($ip);
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) { return null; }
        if (array_key_exists($ip, self::$memo)) { return self::$memo[$ip]; }

        foreach (self::CRAWLER_RANGES as $cidr => $name) {
            if (ProxyRanges::inRange($ip, $cidr)) { return self::$memo[$ip] = $name; }
        }

        return self::$memo[$ip] = self::verifyByDns($ip);
    }

    /** The crawler whose published range overlaps this one, or null (range blocks, SERV-183). */
    public static function inRange(string $cidr): ?string
    {
        foreach (self::CRAWLER_RANGES as $r => $name) {
            if (ProxyRanges::overlap($r, $cidr)) { return $name; }
        }
        return null;
    }

    public static function isGoodBot(string $ip): bool
    {
        return self::nameFor($ip) !== null;
    }

    /**
     * Forward-confirmed reverse DNS.
     *
     * Both lookups are bounded. This runs on the path that blocks an attacker,
     * and on a loaded server DNS is exactly what goes slow first -- an
     * unbounded resolver call here would stall the thing that is supposed to
     * be stopping an attack.
     */
    private static function verifyByDns(string $ip): ?string
    {
        $name = self::ptr($ip);
        if ($name === '') { return null; }
        $name = rtrim(strtolower($name), '.');

        $operator = null;
        foreach (self::RDNS_SUFFIXES as $suffix => $who) {
            // Dot boundary, or "evil-googlebot.com" would match.
            if ($name === $suffix || substr($name, -strlen('.' . $suffix)) === '.' . $suffix) {
                $operator = $who;
                break;
            }
        }
        if ($operator === null) { return null; }

        // Forward-confirm. Anyone who controls an address controls its PTR, so
        // without this step a scraper could name itself crawl-x.googlebot.com
        // and become unblockable.
        foreach (self::forward($name) as $resolved) {
            if ($resolved === $ip) { return $operator; }
        }
        return null;
    }

    /** Reverse lookup, bounded. '' when it cannot be answered. */
    private static function ptr(string $ip): string
    {
        $out = self::dig(['-x', $ip, '+short', '+time=2', '+tries=1']);

        // No dig, no lookup.
        //
        // The obvious fallback is gethostbyaddr(), and it is the wrong answer:
        // it cannot be given a timeout, and this runs on the path that blocks
        // an attacker. On a loaded server DNS is the first thing to go slow,
        // so that fallback would stall the response to an attack precisely
        // when the attack is what made it slow -- and it hung the test suite
        // outright, which is how it was caught.
        //
        // Declining to verify costs a crawler outside the published ranges.
        // Published ranges cover Googlebot and Bingbot, which is the case that
        // actually occurred, and they need no DNS at all.
        return $out === null ? '' : trim((string) ($out[0] ?? ''));
    }

    /** Forward lookup, bounded. @return string[] */
    private static function forward(string $name): array
    {
        $out = self::dig([$name, 'A', '+short', '+time=2', '+tries=1']);
        if ($out !== null) {
            return array_values(array_filter(array_map('trim', $out), static function ($v) {
                return filter_var($v, FILTER_VALIDATE_IP) !== false;
            }));
        }
        return [];   // see ptr(): no unbounded resolver call on this path
    }

    /**
     * Run dig with a hard timeout. null when dig is unavailable, so the caller
     * knows to fall back rather than reading "no answer" into an empty array.
     *
     * @param string[] $args
     * @return string[]|null
     */
    /** Tests: replaces dig. @var (callable(array):?array)|null */
    public static $digStub = null;

    private static function dig(array $args): ?array
    {
        if (self::$digStub !== null) { return (self::$digStub)($args); }
        static $bin = null;
        if ($bin === null) {
            $bin = false;
            foreach (['/usr/bin/dig', '/bin/dig', '/usr/local/bin/dig'] as $p) {
                if (@is_executable($p)) { $bin = $p; break; }
            }
        }
        if ($bin === false) { return null; }

        $cmd = escapeshellarg($bin);
        foreach ($args as $a) { $cmd .= ' ' . escapeshellarg($a); }
        $out = [];
        @exec($cmd . ' 2>/dev/null', $out, $code);
        return $code === 0 ? $out : [];
    }
}
