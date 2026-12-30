<?php
/**
 * SERV-226: a .phar file, read for the rules without running any of it.
 *
 * Until 4.43.3 the scanner and the monitor never opened a .phar file: the
 * PHP-name test was php, pht, phtml and phps. A web shell saved as x.phar was
 * never judged, while the same bytes as x.php were quarantined. A web server
 * that maps .phar to PHP runs it, and so does any include of it.
 *
 * Three kinds of .phar file:
 *   text     plain PHP with a .phar name. Judged exactly as a .php file.
 *   archive  a real phar (phar, zip or tar format, optionally gzip-compressed
 *            as a whole). Judged by its stub, as a .php file, and by the code
 *            files inside it, which only ever REPORT (SERV-56: nothing inside
 *            an archive runs from where it is; the stub is what runs).
 *   broken   says it is an archive but cannot be read as one. Its first 64 KB
 *            are judged as PHP text and the finding says so.
 *
 * NOT PHP's Phar class. Opening an attacker's phar with it unserializes the
 * archive's metadata on PHP 7.4 (the phar:// object-injection route), as
 * root, with every class of this product loaded. The formats are read here
 * byte by byte instead; nothing in the file is unserialized or run.
 *
 * Bounds: at most MAX_ENTRIES entries, MAX_BYTES uncompressed code and
 * MAX_SECONDS per archive. Past any of them the archive is "not fully read",
 * which the caller names in the scan's not-read list and never calls clean.
 * monitor.py's phar_read() is the same reader, step for step.
 */
class PharRead
{
    public const MAX_ENTRIES = 2000;
    public const MAX_BYTES   = 20971520;   // 20 MB of code read out of one archive
    public const MAX_SECONDS = 10;
    public const BROKEN_HEAD = 65536;      // judged as PHP text when the archive cannot be read
    private const TOKEN = '__HALT_COMPILER();';
    private const CODE_NAME = '/\.(?:php\d{0,2}|pht|phtml|phps|phar|inc)$/iD';

    public static function isPharName(string $path): bool
    {
        return preg_match('/\.phar$/iD', $path) === 1;
    }

    /**
     * @return array{kind:string,format:string,stub:string,entries:array<int,array{0:string,1:string}>,
     *               complete:bool,why:string,count:int}
     */
    public static function read(string $c, ?float $deadline = null): array
    {
        $deadline = $deadline ?? microtime(true) + self::MAX_SECONDS;
        $out = ['kind' => 'text', 'format' => '', 'stub' => $c, 'entries' => [], 'complete' => true, 'why' => '', 'count' => 0];
        $raw = $c;
        $whole = substr($c, 0, 2) === "\x1f\x8b" ? 'gzip'
               : (substr($c, 0, 3) === 'BZh' && strlen($c) > 3 && strpos('123456789', $c[3]) !== false ? 'bz2' : '');
        if ($whole !== '') {
            // The whole archive compressed (Phar::GZ, Phar::BZ2, tar.gz with a
            // .phar name). PHP runs code out of either, so both are opened.
            $d = self::unpack($c, $whole, self::MAX_BYTES);
            if (!is_string($d)) {
                return self::broken($c, $d === null ? 'too large: it unpacks to more than ' . self::MAX_BYTES . ' bytes'
                                                    : 'it is ' . $whole . ' data that would not unpack');
            }
            $c = $d;
        }
        if (substr($c, 0, 4) === "PK\x03\x04" || substr($c, 0, 4) === "PK\x05\x06") {
            $r = self::zip($c, $deadline);
        } elseif (strlen($c) >= 512 && substr($c, 257, 5) === 'ustar') {
            $r = self::tar($c, $deadline);
        } elseif (($t = strpos($c, self::TOKEN)) !== false) {
            $r = self::phar($c, $t, $deadline);
        } elseif ($c !== $raw) {
            return self::broken($raw, 'it is ' . $whole . ' data with no archive inside');
        } else {
            return $out;   // text: plain PHP with a .phar name
        }
        if (is_string($r)) { return self::broken($raw, $r); }
        return $r + $out;
    }

    private static function broken(string $c, string $why): array
    {
        // The first 64 KB, or everything before __HALT_COMPILER(); when that
        // is longer: all of it can run, and padding must not hide a shell.
        $t = strpos($c, self::TOKEN);
        $head = $t === false ? self::BROKEN_HEAD : min(max(self::BROKEN_HEAD, $t + strlen(self::TOKEN)), self::MAX_BYTES);
        return ['kind' => 'broken', 'format' => '', 'stub' => substr($c, 0, $head), 'entries' => [],
                'complete' => false, 'why' => 'could not be read as an archive: ' . $why, 'count' => 0];
    }

    /** Is this entry code the rules should read? Its name, or a PHP tag at its start. */
    private static function isCode(string $name, string $head): bool
    {
        if (preg_match(self::CODE_NAME, $name)) { return true; }
        $h = ltrim(substr($head, 0, 96), "\xEF\xBB\xBF \t\r\n");
        if (strncmp($h, '#!', 2) === 0) { $h = ltrim((string) substr($h, (int) strpos($h . "\n", "\n")), "\r\n"); }
        return strncmp($h, '<?', 2) === 0;
    }

    /** Shared bookkeeping: one entry seen. False when a bound stops the read. */
    private static function take(array &$r, string $name, string $data, float $deadline): bool
    {
        $r['count']++;
        if ($r['count'] > self::MAX_ENTRIES) {
            $r['complete'] = false;
            $r['why'] = 'not fully read: more than ' . self::MAX_ENTRIES . ' entries';
            return false;
        }
        if (microtime(true) > $deadline) {
            $r['complete'] = false;
            $r['why'] = 'not fully read: over the ' . self::MAX_SECONDS . '-second limit';
            return false;
        }
        $r['bytes'] += strlen($data);
        if ($r['bytes'] > self::MAX_BYTES) {
            $r['complete'] = false;
            $r['why'] = 'not fully read: more than ' . self::MAX_BYTES . ' bytes of code inside';
            return false;
        }
        if ($name === '.phar/stub.php') { $r['stub'] = $data; return true; }
        if (strpos($name, '.phar/') === 0) { return true; }   // the archive's own bookkeeping
        $r['entries'][] = [$name, $data];
        return true;
    }

    /**
     * Shakaal #25: never trust the size an archive states. gzinflate() and
     * bzdecompress() unpack to whatever the data says: a 435-byte .phar
     * (a bz2 entry "of 10 bytes", really 400 MB) took the scan to 1.2 GB.
     * Both are unpacked as a stream here, a few KB of input at a time, and
     * stopped as soon as the output passes $cap.
     *
     * @return string|null|false the bytes; null: more than $cap ("too large"); false: would not unpack
     */
    public static function unpack(string $data, string $kind, int $cap)
    {
        if ($kind === 'bz2') { return self::bunzip($data, $cap); }
        if (!function_exists('inflate_init')) { return false; }
        $ctx = @inflate_init($kind === 'gzip' ? ZLIB_ENCODING_GZIP : ZLIB_ENCODING_RAW);
        if ($ctx === false) { return false; }
        $out = '';
        $n = strlen($data);
        // 4 KB in: deflate's ratio tops out near 1:1032, so at most ~4 MB out per step.
        for ($o = 0; $o < $n; $o += 4096) {
            $part = @inflate_add($ctx, (string) substr($data, $o, 4096), $o + 4096 >= $n ? ZLIB_FINISH : ZLIB_SYNC_FLUSH);
            if ($part === false) { return false; }
            $out .= $part;
            if (strlen($out) > $cap) { return null; }
            if (inflate_get_status($ctx) === ZLIB_STREAM_END) { break; }
        }
        return $out;
    }

    /**
     * bzip2 has no incremental API in PHP but bzread(), which unpacks only
     * what is asked for. It needs a real file descriptor opened read-only, so
     * the compressed bytes go through an anonymous tmpfile().
     *
     * Shakaal #29: that copy must not outlive the process. A kill -9 (a
     * timeout, the OOM killer) skips every finally and close, so the name is
     * unlinked BEFORE a byte is written: bzopen() and the tmpfile hold open
     * descriptors to a file no directory lists, which the kernel frees with
     * the process however it ends. The copy is capped at MAX_BYTES too.
     * (Windows cannot unlink an open file; there the copy goes on close.)
     *
     * @return string|null|false
     */
    private static function bunzip(string $data, int $cap)
    {
        if (!function_exists('bzopen')) { return false; }
        if (strlen($data) > self::MAX_BYTES) { return null; }   // the copy is bounded like the output
        $t = @tmpfile();
        if ($t === false) { return false; }
        $out = '';
        $bz = false;
        try {
            $path = (string) (stream_get_meta_data($t)['uri'] ?? '');
            // bzopen() refuses the r+ stream itself; its path opens read-only.
            // Opened while still empty: bzopen() reads nothing until bzread().
            $bz = $path === '' ? false : @bzopen($path, 'r');
            if ($bz === false) { return false; }
            if (DIRECTORY_SEPARATOR === '/') { @unlink($path); }
            if (@fwrite($t, $data) !== strlen($data) || !@fflush($t)) { return false; }
            while (true) {
                $part = @bzread($bz, 65536);
                if ($part === false || @bzerrno($bz) !== 0) { $out = false; break; }
                if ($part === '') { break; }
                $out .= $part;
                if (strlen($out) > $cap) { $out = null; break; }
            }
            return $out === '' ? false : $out;
        } finally {
            if ($bz !== false) { @bzclose($bz); }
            @fclose($t);
        }
    }

    /**
     * One compressed entry, within what is left of the 20 MB budget. Null when
     * it is not to be read; $stop is set when nothing more may be.
     */
    private static function unpackEntry(array &$r, string $name, string $data, string $kind, bool &$stop): ?string
    {
        $left = self::MAX_BYTES - $r['bytes'];
        $d = self::unpack($data, $kind, $left);
        if (is_string($d)) { return $d; }
        $r['complete'] = false;
        $r['count']++;
        if ($d === null) {
            $r['why'] = 'not fully read: ' . $name . ' is too large (it unpacks to more than the ' . self::MAX_BYTES
                      . '-byte limit for code in one archive)';
            $stop = true;
        } else {
            $r['why'] = 'not fully read: ' . $name . ' would not unpack';
        }
        return null;
    }

    /** Before each entry: the entry count and the clock, checked before any unpacking. */
    private static function mayGoOn(array &$r, float $deadline): bool
    {
        if ($r['count'] >= self::MAX_ENTRIES) {
            $r['complete'] = false;
            $r['why'] = 'not fully read: more than ' . self::MAX_ENTRIES . ' entries';
            return false;
        }
        if (microtime(true) > $deadline) {
            $r['complete'] = false;
            $r['why'] = 'not fully read: over the ' . self::MAX_SECONDS . '-second limit';
            return false;
        }
        return true;
    }

    /** PHP's own phar format: stub, __HALT_COMPILER();, manifest, file data, signature. */
    private static function phar(string $c, int $t, float $deadline)
    {
        $n = strlen($c);
        $after = $t + strlen(self::TOKEN);
        $manifestAt = null;
        foreach ([" ?>\r\n", " ?>\n", " ?>", "?>\r\n", "?>\n", "?>", "\r\n", "\n", ''] as $sfx) {
            if ($sfx !== '' && substr($c, $after, strlen($sfx)) !== $sfx) { continue; }
            $m = $after + strlen($sfx);
            if ($m + 4 > $n) { continue; }
            $len = unpack('V', substr($c, $m, 4))[1];
            if ($len >= 18 && $m + 4 + $len <= $n) { $manifestAt = $m; break; }
        }
        if ($manifestAt === null) { return 'there is no manifest after __HALT_COMPILER();'; }
        $r = ['kind' => 'archive', 'format' => 'phar', 'stub' => substr($c, 0, $after + (substr($c, $after, 3) === ' ?>' ? 3 : 0)),
              'entries' => [], 'complete' => true, 'why' => '', 'count' => 0, 'bytes' => 0];
        $len = unpack('V', substr($c, $manifestAt, 4))[1];
        $p = $manifestAt + 4;
        $end = $p + $len;
        $nFiles = unpack('V', substr($c, $p, 4))[1];
        $p += 4 + 2 + 4;   // file count, API version, global flags
        $alias = unpack('V', substr($c, $p, 4))[1];
        $p += 4 + $alias;
        if ($p + 4 > $end) { return 'its manifest is shorter than it says'; }
        $meta = unpack('V', substr($c, $p, 4))[1];
        $p += 4 + $meta;
        if ($p > $end) { return 'its manifest is shorter than it says'; }
        $list = [];
        for ($i = 0; $i < $nFiles; $i++) {
            if ($i >= self::MAX_ENTRIES) { $r['complete'] = false; $r['why'] = 'not fully read: more than ' . self::MAX_ENTRIES . ' entries'; break; }
            if ($p + 4 > $end) { return 'its manifest lists more files than it holds'; }
            $nl = unpack('V', substr($c, $p, 4))[1];
            if ($nl < 1 || $nl > 4096 || $p + 4 + $nl + 24 > $end) { return 'an entry in its manifest is malformed'; }
            $name = substr($c, $p + 4, $nl);
            $f = unpack('Vusize/Vts/Vcsize/Vcrc/Vflags/Vmeta', substr($c, $p + 4 + $nl, 24));
            $p += 4 + $nl + 24 + $f['meta'];
            if ($p > $end) { return 'an entry in its manifest is malformed'; }
            $list[] = [ltrim(str_replace('\\', '/', $name), '/'), $f];
        }
        $o = $end;
        foreach ($list as [$name, $f]) {
            if (!self::mayGoOn($r, $deadline)) { break; }
            if ($o + $f['csize'] > $n) { return 'its file data is shorter than its manifest says'; }
            $data = (string) substr($c, $o, $f['csize']);
            $o += $f['csize'];
            $code = self::isCode($name, ($f['flags'] & 0x3000) === 0 ? $data : '');
            if (!$code && ($f['flags'] & 0x3000) !== 0 && !preg_match('/\.(?:json|md|txt|lock|xml|dist|yml|yaml|neon|png|gif|svg|css|js|map|html?|crt|pem)$/i', $name)) {
                $code = true;   // compressed with a name that says nothing: look inside
            }
            if (!$code) {
                if (++$r['count'] > self::MAX_ENTRIES) { $r['complete'] = false; $r['why'] = 'not fully read: more than ' . self::MAX_ENTRIES . ' entries'; break; }
                continue;
            }
            if (($f['flags'] & 0x3000) !== 0) {
                $stop = false;
                $data = self::unpackEntry($r, $name, $data, ($f['flags'] & 0x1000) !== 0 ? 'raw' : 'bz2', $stop);
                if ($data === null) { if ($stop) { break; } continue; }
            }
            if (!self::isCode($name, $data)) { $r['count']++; continue; }
            if (!self::take($r, $name, $data, $deadline)) { break; }
        }
        unset($r['bytes']);
        return $r;
    }

    /** A zip-format phar: the central directory, then each entry's local header. */
    private static function zip(string $c, float $deadline)
    {
        $n = strlen($c);
        $w = min($n, 65557);
        $e = strrpos(substr($c, $n - $w), "PK\x05\x06");
        if ($e !== false) { $e += $n - $w; }
        if ($e === false || $e + 22 > $n) { return 'it has no zip directory'; }
        $d = unpack('vcount/Vsize/Voff', substr($c, $e + 10, 10));
        if ($d['off'] + $d['size'] > $e) { return 'its zip directory points past its end'; }
        $r = ['kind' => 'archive', 'format' => 'zip', 'stub' => '', 'entries' => [], 'complete' => true, 'why' => '', 'count' => 0, 'bytes' => 0];
        $o = $d['off'];
        for ($i = 0; $i < $d['count']; $i++) {
            if (!self::mayGoOn($r, $deadline)) { break; }
            if ($o + 46 > $e || substr($c, $o, 4) !== "PK\x01\x02") { return 'its zip directory is malformed'; }
            $h = unpack('vmethod', substr($c, $o + 10, 2)) + unpack('Vcsize/Vusize/vnl/vxl/vkl', substr($c, $o + 20, 14))
               + unpack('Vlocal', substr($c, $o + 42, 4));
            $name = (string) substr($c, $o + 46, $h['nl']);
            $o += 46 + $h['nl'] + $h['xl'] + $h['kl'];
            if (substr($name, -1) === '/') { continue; }
            $lo = $h['local'];
            if ($lo + 30 > $n || substr($c, $lo, 4) !== "PK\x03\x04") { return 'an entry of its zip directory has no local header'; }
            $l = unpack('vnl/vxl', substr($c, $lo + 26, 4));
            $at = $lo + 30 + $l['nl'] + $l['xl'];
            if ($at + $h['csize'] > $n) { return 'an entry is shorter than its zip directory says'; }
            $nameOk = preg_match(self::CODE_NAME, $name) || $name === '.phar/stub.php';
            $raw = (string) substr($c, $at, $h['csize']);
            if (!$nameOk && $h['method'] === 0 && !self::isCode($name, $raw)) { $r['count']++; continue; }
            if (!$nameOk && $h['method'] !== 0
                && preg_match('/\.(?:json|md|txt|lock|xml|dist|yml|yaml|neon|png|gif|svg|css|js|map|html?|crt|pem)$/i', $name)) { $r['count']++; continue; }
            if ($h['method'] === 0) {
                $data = $raw;
            } else {
                $stop = false;
                $kind = $h['method'] === 8 ? 'raw' : ($h['method'] === 12 ? 'bz2' : '');
                $data = $kind === '' ? null : self::unpackEntry($r, $name, $raw, $kind, $stop);
                if ($kind === '') { $r['complete'] = false; $r['why'] = 'not fully read: ' . $name . ' uses a compression this reader does not open'; $r['count']++; }
                if ($data === null) { if ($stop) { break; } continue; }
            }
            if (!$nameOk && !self::isCode($name, $data)) { $r['count']++; continue; }
            if (!self::take($r, $name, $data, $deadline)) { break; }
        }
        unset($r['bytes']);
        return $r;
    }

    /** A tar-format phar: 512-byte headers, ustar names. */
    private static function tar(string $c, float $deadline)
    {
        $n = strlen($c);
        $r = ['kind' => 'archive', 'format' => 'tar', 'stub' => '', 'entries' => [], 'complete' => true, 'why' => '', 'count' => 0, 'bytes' => 0];
        $o = 0;
        while ($o + 512 <= $n) {
            if (!self::mayGoOn($r, $deadline)) { break; }
            $h = substr($c, $o, 512);
            if (trim($h, "\0") === '') { break; }
            if (substr($h, 257, 5) !== 'ustar') { return 'a tar header is malformed'; }
            $name = rtrim(substr($h, 0, 100), "\0");
            $pre = rtrim(substr($h, 345, 155), "\0");
            if ($pre !== '') { $name = $pre . '/' . $name; }
            $sz = octdec(trim(substr($h, 124, 12), "\0 "));
            $type = $h[156];
            $o += 512;
            if ($sz < 0 || $o + $sz > $n) { return 'an entry is shorter than its tar header says'; }
            if ($type === '0' || $type === "\0") {
                $data = (string) substr($c, $o, (int) $sz);
                if (self::isCode($name, $data) || $name === '.phar/stub.php') {
                    if (!self::take($r, $name, $data, $deadline)) { break; }
                } else {
                    $r['count']++;
                    if ($r['count'] > self::MAX_ENTRIES) { $r['complete'] = false; $r['why'] = 'not fully read: more than ' . self::MAX_ENTRIES . ' entries'; break; }
                }
            }
            $o += (int) (ceil($sz / 512) * 512);
        }
        unset($r['bytes']);
        return $r;
    }
}
