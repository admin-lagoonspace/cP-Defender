<?php

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';

/**
 * Country of an IP address from a local copy of DB-IP's "IP to Country Lite".
 *
 * Until 4.41.3 every reputation check asked ip-api.com over plain HTTP, with
 * a real visitor's address in the URL, on a free service whose terms forbid
 * commercial use (SERV-100). Decided 14 Dec 2026: a local country database.
 *
 * DB-IP Lite is CC BY 4.0: commercial use and redistribution are allowed with
 * attribution to DB-IP.com, which the panel shows beside the country
 * (ATTRIBUTION). It is updated monthly; the copy here is refreshed when it is
 * over REFRESH_DAYS old, by the reputation job, over HTTPS, and never per
 * lookup. A lookup is local file reads only: a binary search over a compact
 * sorted table, a few dozen bytes per step, no memory for the whole list.
 *
 * Table: one file per family. v4 records are start(4) end(4) cc(2) = 10 bytes,
 * v6 records start(16) end(16) cc(2) = 34 bytes, sorted by start, network
 * byte order. Built from the CSV in one pass; the CSV is never kept.
 */
class GeoCountry
{
    public const ATTRIBUTION = 'IP Geolocation by DB-IP (db-ip.com), CC BY 4.0';
    public const ATTRIBUTION_URL = 'https://db-ip.com';
    /** Older than this, the copy is refreshed (DB-IP publishes monthly). */
    public const REFRESH_DAYS = 35;
    /** The compressed download may not be larger (Dec 2026: 29.6 MB CSV). */
    public const MAX_DOWNLOAD = 67108864;
    /** Failed refreshes are not retried sooner than this. */
    public const RETRY_SECS = 86400;

    public static function dir(): string
    {
        $d = getenv('SG_GEO_DIR') ?: (SG_ROOT . '/cache/geo');
        if (!is_dir($d)) { @mkdir($d, 0755, true); }
        return $d;
    }

    /** Where the monthly file is fetched from; overridable for tests only. */
    public static function base(): string
    {
        return rtrim(getenv('SG_GEO_BASE') ?: 'https://download.db-ip.com/free', '/');
    }

    /** Two-letter code, or '' when unknown (no table yet, or no range holds it). */
    public static function lookup(string $ip): string
    {
        $bin = @inet_pton($ip);
        if ($bin === false) { return ''; }
        $v4 = strlen($bin) === 4;
        $w = $v4 ? 4 : 16;
        $rec = 2 * $w + 2;
        $f = self::dir() . ($v4 ? '/country-v4.bin' : '/country-v6.bin');
        $fh = @fopen($f, 'rb');
        if ($fh === false) { return ''; }
        $n = (int) (filesize($f) / $rec);
        $lo = 0; $hi = $n - 1; $cc = '';
        while ($lo <= $hi) {
            $mid = ($lo + $hi) >> 1;
            fseek($fh, $mid * $rec);
            $r = (string) fread($fh, $rec);
            if (strlen($r) !== $rec) { break; }
            $start = substr($r, 0, $w); $end = substr($r, $w, $w);
            if (strcmp($bin, $start) < 0) { $hi = $mid - 1; }
            elseif (strcmp($bin, $end) > 0) { $lo = $mid + 1; }
            else { $cc = substr($r, 2 * $w, 2); break; }
        }
        fclose($fh);
        return preg_match('/^[A-Z]{2}$/', $cc) && $cc !== 'ZZ' ? $cc : '';
    }

    /** Age of the table in seconds, or null when there is none. */
    public static function age(?int $now = null): ?int
    {
        $m = @filemtime(self::dir() . '/country-v4.bin');
        return $m === false ? null : ($now ?? time()) - $m;
    }

    /**
     * Fetch and build when the table is missing or over REFRESH_DAYS old.
     * Never more than one failed try a day. Returns what happened, in words.
     */
    public static function refreshIfStale(?int $now = null): string
    {
        $now = $now ?? time();
        $age = self::age($now);
        if ($age !== null && $age < self::REFRESH_DAYS * 86400) { return 'current'; }
        if ((string) (Database::setting('geo_country', 'dbip') ?? 'dbip') === 'off') { return 'off'; }
        $last = (int) (Database::setting('geo_country_tried', '0') ?? 0);
        if ($now - $last < self::RETRY_SECS) { return 'waiting'; }
        Database::setSetting('geo_country_tried', (string) $now);
        $r = self::update($now);
        if ($r !== '') {
            Logger::warn('Country database not refreshed: ' . $r);
            return 'failed: ' . $r;
        }
        return 'updated';
    }

    /**
     * Download this month's file (or last month's, early in a month) and
     * build the tables. '' on success, otherwise why not; the old tables stay.
     */
    public static function update(?int $now = null): string
    {
        $now = $now ?? time();
        $why = 'no file';
        foreach ([gmdate('Y-m', $now), gmdate('Y-m', strtotime('first day of last month', $now))] as $ym) {
            $tmp = self::dir() . '/download.tmp';
            $why = self::fetch(self::base() . "/dbip-country-lite-$ym.csv.gz", $tmp);
            if ($why === '') {
                $why = self::build($tmp);
                @unlink($tmp);
                if ($why === '') { return ''; }
            }
            @unlink($tmp);
        }
        return $why;
    }

    private static function fetch(string $url, string $to): string
    {
        $ctx = stream_context_create(['http' => ['timeout' => 60, 'follow_location' => 1, 'max_redirects' => 3,
                                                 'user_agent' => 'ServerScrub'],
                                      'ssl'  => ['verify_peer' => true, 'verify_peer_name' => true]]);
        $in = @fopen($url, 'rb', false, $ctx);
        if ($in === false) { return 'could not open ' . $url; }
        $out = @fopen($to, 'wb');
        if ($out === false) { fclose($in); return 'could not write ' . $to; }
        $n = 0;
        while (!feof($in)) {
            $b = fread($in, 65536);
            if ($b === false) { break; }
            $n += strlen($b);
            if ($n > self::MAX_DOWNLOAD) { fclose($in); fclose($out); return 'larger than ' . self::MAX_DOWNLOAD . ' bytes'; }
            fwrite($out, $b);
        }
        fclose($in); fclose($out);
        return $n > 0 ? '' : 'empty answer from ' . $url;
    }

    /**
     * Build both tables from a gzipped "start,end,CC" CSV. Rows must be
     * sorted and not overlap, as DB-IP publishes them; any that are not
     * refuse the whole file. Swapped in by rename: a lookup never sees half.
     */
    public static function build(string $gz): string
    {
        $in = @gzopen($gz, 'rb');
        if ($in === false) { return 'not a gzip file'; }
        $d = self::dir();
        $o4 = fopen("$d/country-v4.bin.new", 'wb');
        $o6 = fopen("$d/country-v6.bin.new", 'wb');
        $prev = ['4' => '', '6' => ''];
        $rows = 0; $bad = '';
        while (($line = gzgets($in, 512)) !== false) {
            $p = str_getcsv(trim($line));
            if (count($p) < 3) { continue; }
            $a = @inet_pton(trim($p[0])); $b = @inet_pton(trim($p[1])); $cc = strtoupper(trim($p[2]));
            if ($a === false || $b === false || strlen($a) !== strlen($b) || !preg_match('/^[A-Z]{2}$/', $cc)) { continue; }
            $k = strlen($a) === 4 ? '4' : '6';
            if (strcmp($a, $b) > 0 || ($prev[$k] !== '' && strcmp($a, $prev[$k]) <= 0)) { $bad = 'rows out of order at ' . $p[0]; break; }
            $prev[$k] = $b;
            fwrite($k === '4' ? $o4 : $o6, $a . $b . $cc);
            $rows++;
        }
        gzclose($in); fclose($o4); fclose($o6);
        if ($bad === '' && ($rows === 0 || $prev['4'] === '')) { $bad = 'no IPv4 ranges in the file'; }
        if ($bad !== '') { @unlink("$d/country-v4.bin.new"); @unlink("$d/country-v6.bin.new"); return $bad; }
        rename("$d/country-v6.bin.new", "$d/country-v6.bin");
        rename("$d/country-v4.bin.new", "$d/country-v4.bin");
        return '';
    }
}
