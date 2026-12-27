<?php
/**
 * ServerScrub -- which sites a system user owns, for the site-owner pages
 * (SERV-142).
 *
 * The answer comes from the site inventory (SERV-137, SiteInventory), which
 * was being built at the same time as this. The owner pages ask through this
 * one small interface so that they do not depend on how the inventory is
 * built, and so that a test can hand them a fixed answer.
 *
 * Null means "could not be listed" and is never the same as "no sites": an
 * owner whose inventory failed is told so, not shown an empty, green page.
 */

require_once __DIR__ . '/SiteInventory.php';

interface OwnerSiteSource
{
    /**
     * The sites this system user owns, or null when that cannot be known.
     *
     * @return array<int,array{domain:string,aliases:string[],docroot:string,source:string}>|null
     */
    public function sitesOf(string $user): ?array;

    /** Why sitesOf() answered null; '' when it did not. */
    public function lastError(): string;
}

/** The real answer: SiteInventory, when it is installed. */
final class InventoryOwnerSites implements OwnerSiteSource
{
    /** @var string */
    private $error = '';
    /** @var callable|null test seam: fn(): array, shaped as SiteInventory::get() */
    private $inventory;

    public function __construct(?callable $inventory = null) { $this->inventory = $inventory; }

    public function sitesOf(string $user): ?array
    {
        $this->error = '';
        try {
            $inv = $this->inventory !== null ? ($this->inventory)() : SiteInventory::get();
        } catch (Throwable $e) {
            $this->error = 'the site inventory could not be read: ' . $e->getMessage();
            return null;
        }
        if (empty($inv['sites_known'])) {
            $this->error = 'no web server configuration was found, so the sites on this server are unknown';
            return null;
        }
        // Filtered here from the same answer whose sites_known was asked,
        // rather than SiteInventory::sitesOf(), which answers [] also when the
        // sites are unknown and would read the inventory a second time.
        $out = [];
        foreach ((array) ($inv['sites'] ?? []) as $s) {
            if (!is_array($s) || (string) ($s['owner'] ?? '') !== $user) { continue; }
            $out[] = OwnerSites::shape($s);
            if (count($out) >= OwnerSites::MAX_SITES) { break; }
        }
        return $out;
    }

    public function lastError(): string { return $this->error; }
}

final class OwnerSites
{
    /** At most this many sites per owner are shown and used as scan roots. */
    public const MAX_SITES = 200;

    /** @var OwnerSiteSource|null */
    private static $source = null;

    /** Test seam, and where another inventory would be plugged in. */
    public static function useSource(?OwnerSiteSource $s): void { self::$source = $s; }

    public static function source(): OwnerSiteSource
    {
        if (self::$source === null) { self::$source = new InventoryOwnerSites(); }
        return self::$source;
    }

    /**
     * Sites of one user, or ['sites' => null, 'error' => why].
     *
     * @return array{sites:?array,error:string}
     */
    public static function of(string $user): array
    {
        $src = self::source();
        try {
            $sites = $src->sitesOf($user);
        } catch (Throwable $e) {
            return ['sites' => null, 'error' => 'the site inventory failed: ' . $e->getMessage()];
        }
        if ($sites === null) {
            $why = $src->lastError();
            return ['sites' => null, 'error' => $why !== '' ? $why : 'the site inventory gave no answer'];
        }
        $out = [];
        foreach ($sites as $s) {
            if (is_array($s)) { $out[] = self::shape($s); }
            if (count($out) >= self::MAX_SITES) { break; }
        }
        return ['sites' => $out, 'error' => ''];
    }

    /** One site, only the fields an owner page shows, every value a string. */
    public static function shape(array $s): array
    {
        $aliases = [];
        foreach ((array) ($s['aliases'] ?? []) as $a) {
            if (is_string($a) && $a !== '') { $aliases[] = $a; }
        }
        return [
            'domain'  => (string) ($s['domain'] ?? ''),
            'aliases' => array_slice($aliases, 0, 50),
            'docroot' => rtrim((string) ($s['docroot'] ?? ''), '/'),
            'source'  => (string) ($s['source'] ?? ''),
        ];
    }
}
