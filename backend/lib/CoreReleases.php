<?php

/**
 * Which WordPress releases ship this exact file? (SERV-84)
 *
 * The core check compared a site with ONE release: the one its
 * wp-includes/version.php names. An update replaces that file late, so the
 * first file it copied, the new update-core.php, read as tampering and the old
 * one was put back -- on one site four times, about every 12 hours. Content
 * that WordPress itself published for that path is never tampering, whichever
 * release it belongs to.
 *
 * Releases up to our build are in backend/data/wp-core-releases.json
 * (scripts/build-core-releases.py), so this needs no network. It holds en_US.
 * A localised package differs from it in version.php, by one line that is
 * taken off here, and in a few texts, for which that locale's own list is
 * asked. A release newer than the build is looked up at wordpress.org. When a
 * lookup that was needed fails, $failed is set: "not found" then means "could
 * not be checked", never "tampered with".
 */

declare(strict_types=1);

require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/CoreReleaseData.php';
require_once __DIR__ . '/CoreIntegrity.php';

class CoreReleases extends CoreReleaseData
{
    /** Lists asked of wordpress.org in one check of one site. */
    public const MAX_LOOKUPS = 5;
    /** Releases believed from unpacked packages, per site. */
    public const MAX_PACKAGES = 2;

    /** A lookup this check needed could not be made. */
    public bool $failed = false;

    private string $locale;
    /** @var string[] */
    private array $also;
    private int $lookups = 0;
    private ?array $newer = null;
    /** "version/locale" => rel => md5, or null */
    private array $lists = [];

    /**
     * @param string[] $packages releases seen in packages unpacked on the site
     * @param array $installed the list of the installed release
     */
    public function __construct(string $version, string $locale, array $packages, array $installed)
    {
        $this->locale = $locale;
        $this->also   = array_slice($packages, 0, self::MAX_PACKAGES);
        $this->lists["$version/$locale"] = $installed;
    }

    // ── One site's check ────────────────────────────────────────────────────

    /**
     * Releases that ship this content at this path. Empty: none, or, when
     * $failed is set, not known.
     *
     * @param string[] $seen releases other files of the site belong to
     * @return string[]
     */
    public function find(string $rel, string $path, string $md5, array $seen = []): array
    {
        $r = self::of($rel, $md5);
        if (!$r && $rel === 'wp-includes/version.php') {
            $r = self::ofContent($rel, (string) @file_get_contents($path, false, null, 0, 65536));
        }
        foreach ($this->lists as $k => $l) {
            if (($l[$rel] ?? '') === $md5) { $r[] = explode('/', (string) $k)[0]; }
        }
        if ($r) { return array_values(array_unique($r)); }
        // Not asked for every release: the ones an unpacked package or the
        // other files point to, then the ones published since the build.
        // A package may claim any number: it is asked for only if it exists.
        $new = $this->newer();
        $also = array_filter($this->also, function ($v) use ($new) { return self::bundled($v) || in_array($v, $new, true); });
        $try = [];
        foreach (array_merge($also, array_slice($seen, 0, 3)) as $v) {
            $try[] = [(string) $v, $this->locale];
            $try[] = [(string) $v, 'en_US'];
        }
        foreach ($new as $v) {
            $try[] = [$v, 'en_US'];
            $try[] = [$v, $this->locale];
        }
        foreach ($try as [$v, $l]) {
            if ($l === 'en_US' && self::bundled($v)) { continue; }
            $s = $this->list($v, $l);
            if (($s[$rel] ?? '') === $md5) { return [$v]; }
        }
        return [];
    }

    /** rel => md5 of a release, in this site's language unless told otherwise; null when it cannot be had. */
    public function list(string $v, ?string $locale = null): ?array
    {
        $l = $locale ?? $this->locale;
        $k = "$v/$l";
        if (array_key_exists($k, $this->lists)) { return $this->lists[$k]; }
        if ($l === 'en_US' && ($b = self::sums($v)) !== null) { return $this->lists[$k] = $b; }
        if (!CoreIntegrity::haveChecksums($v, $l)) {
            if ($this->lookups >= self::MAX_LOOKUPS) { $this->failed = true; return null; }
            $this->lookups++;
        }
        $c = CoreIntegrity::checksums($v, $l);
        if ($c['sums'] === null && strpos($c['error'], 'checksums unavailable') === 0) { $this->failed = true; }
        return $this->lists[$k] = $c['sums'];
    }

    /** Releases wordpress.org has published that our data does not hold, newest first. @return string[] */
    private function newer(): array
    {
        if ($this->newer !== null) { return $this->newer; }
        $f = CoreIntegrity::cacheDir() . '/releases.json';
        $all = is_file($f) && time() - (int) @filemtime($f) < 86400 ? json_decode((string) @file_get_contents($f), true) : null;
        if (!is_array($all)) {
            if ($this->lookups >= self::MAX_LOOKUPS) { $this->failed = true; return []; }
            $this->lookups++;
            $r = CoreIntegrity::fetch(CoreIntegrity::apiBase() . '/core/stable-check/1.0/');
            $j = $r['body'] === null ? null : json_decode($r['body'], true);
            if (!is_array($j)) { $this->failed = true; return $this->newer = []; }
            $all = array_values(array_filter(array_map('strval', array_keys($j)), function ($v) {
                return preg_match('/^\d+\.\d+(?:\.\d+)?$/', $v) && version_compare($v, '5.0', '>=');
            }));
            @file_put_contents($f, json_encode($all));
        }
        $new = array_values(array_filter($all, function ($v) { return is_string($v) && !self::bundled($v); }));
        usort($new, function ($a, $b) { return version_compare($b, $a); });
        return $this->newer = $new;
    }
}
