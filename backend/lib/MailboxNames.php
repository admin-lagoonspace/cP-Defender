<?php
/**
 * ServerScrub — does a mailbox name look made up? (SERV-194)
 *
 * WHY. On 2 Dec 2026 a production server gained 160 mailboxes on 105
 * accounts in about 8 minutes, every one named <word>-<four random letters>.
 * No person ever used them; 27 later signed in and sent 167 messages over 17
 * days. Nothing in ServerScrub looked at mailbox names at all.
 *
 * WHAT THIS IS NOT. A name is never reported on its own (SERV-194 req 2): it is
 * one of two signs, the other being a sign-in from an address nobody else on
 * the account uses. So this leans towards "random" for short suffixes, and the
 * second sign carries the weight. A real "anna.k" or "priya.sharma" passes;
 * "office-qzvk" does not.
 *
 * HOW. Letter pairs. English (and transliterated Indian) names are built from
 * a few hundred common pairs; a random four-letter string draws mostly from
 * the other four hundred. A token with no vowel, or under half its pairs
 * common, looks random. A short word list stops real suffixes ("sales-team",
 * "info-shop") being caught.
 *
 * Pure functions: no I/O, safe to call anywhere.
 */
class MailboxNames
{
    /** Common letter pairs. Order is irrelevant; it is a set. */
    private const PAIRS = 'th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh ir su id os iv ia am fi ci vi pl ig tu ev ld ry mp fe bl ab gh ty op wo sa ay ex ke fr oo av ag if ap gr od bo sp rd do uc bu ei ov by rm ep tt oc fa ef cu rn sc gi da yo cr cl du ga qu ue ff ba ey ls va um pp ua up lu go ht ru ug ds lt pi rc rr eg au ck ew mu br bi pt ak pu ui rg ib tl ny ki rk ys ob mm fu ph og ms ye ud mb ip ub oi rl gu dr hr cc tw ft wn nu af hu nn eo vo rv nf xp gn sm fl iz ok nl my gl aw ju oa eq sy sl ps jo nk ka ks ya ja sk hy ix eb ze za kh ku dh bh nj jy ee oh ah uk ik ek kr kt nm dy iy';

    /** Real words often used after a dash or dot in a mailbox name. */
    private const WORDS = 'info mail team shop blog desk help news user test home work jobs care sale sales main web admin site data book list club room live chat call fax tech dev ops hr pay bill art law dept noreply accounts office support contact billing hello admin ceo cfo cto';

    private static $pairs = null;
    private static $words = null;

    /** @return array<string,bool> */
    private static function set(string $s): array
    {
        return array_fill_keys(preg_split('/\s+/', trim($s)), true);
    }

    /**
     * Does this local part (the bit before @) look randomly generated?
     * Returns the reason in words, or '' when it looks like a real name.
     */
    public static function randomReason(string $local): string
    {
        $local = strtolower(trim($local));
        if ($local === '') { return ''; }
        $tokens = preg_split('/[-_.+]+/', $local, -1, PREG_SPLIT_NO_EMPTY);
        // "<role word>-<short tag>" is how a generator names things and rarely
        // how a person does: after a role word, a 4-6 letter tag must be a word
        // or made wholly of common pairs.
        $afterRole = count($tokens) >= 2 && self::isWord($tokens[0]);
        foreach ($tokens as $i => $t) {
            if ($afterRole && $i > 0 && preg_match('/^[a-z]{4,6}$/', $t) && !self::isWord($t)
                && self::pairRatio($t) < 1.0) {
                return sprintf('a role word followed by an unusual tag "%s"', $t);
            }
            // Letters and digits mixed, three or more of each: "x7k2m9".
            if (preg_match_all('/[0-9]/', $t) >= 3 && preg_match_all('/[a-z]/', $t) >= 3
                && preg_match('/[a-z][0-9]+[a-z]/', $t)) {
                return 'letters and digits mixed (' . $t . ')';
            }
            if (!preg_match('/^[a-z]{4,}$/', $t)) { continue; }
            if (self::isWord($t)) { continue; }
            if (!preg_match('/[aeiouy]/', $t)) { return 'no vowel in "' . $t . '"'; }
            $r = self::pairRatio($t);
            if ($r < 0.5) {
                return sprintf('unusual letters in "%s" (%d%% common letter pairs)', $t, (int) round($r * 100));
            }
        }
        return '';
    }

    public static function looksRandom(string $local): bool
    {
        return self::randomReason($local) !== '';
    }

    public static function isWord(string $t): bool
    {
        if (self::$words === null) { self::$words = self::set(self::WORDS); }
        return isset(self::$words[$t]);
    }

    /** Share of a token's letter pairs that are common, 0..1. */
    public static function pairRatio(string $t): float
    {
        if (self::$pairs === null) { self::$pairs = self::set(self::PAIRS); }
        $n = strlen($t) - 1;
        if ($n < 1) { return 1.0; }
        $hit = 0;
        for ($i = 0; $i < $n; $i++) {
            if (isset(self::$pairs[substr($t, $i, 2)])) { $hit++; }
        }
        return $hit / $n;
    }

    /**
     * The shape of a name: the first part kept, the rest reduced to a class
     * and length. "office-qzvk" -> "office-[a-z]{4}", "x7k2m9" -> "[a-z0-9]{6}".
     */
    public static function shape(string $local): string
    {
        $local = strtolower($local);
        $parts = preg_split('/([-_.+]+)/', $local, -1, PREG_SPLIT_DELIM_CAPTURE | PREG_SPLIT_NO_EMPTY);
        // One part: a real name is kept as it is ("info" on fifty accounts is
        // a repeat, not a pattern); a generated one becomes its class.
        if (count($parts) < 2) { return self::looksRandom($local) ? self::cls($local) : $local; }
        $out = $parts[0];
        for ($i = 1; $i < count($parts); $i++) {
            $out .= ($i % 2 === 1) ? $parts[$i] : self::cls($parts[$i]);
        }
        return $out;
    }

    private static function cls(string $t): string
    {
        $n = strlen($t);
        if (preg_match('/^[a-z]+$/', $t)) { return '[a-z]{' . $n . '}'; }
        if (preg_match('/^[0-9]+$/', $t)) { return '[0-9]{' . $n . '}'; }
        return '[a-z0-9]{' . $n . '}';
    }

    /**
     * The name pattern most of a group shares, if one does.
     * @param string[] $locals
     * @return array{pattern:string,count:int}|null  null when no shape covers half
     */
    public static function sharedPattern(array $locals): ?array
    {
        if (!$locals) { return null; }
        $c = [];
        foreach ($locals as $l) { $s = self::shape($l); $c[$s] = ($c[$s] ?? 0) + 1; }
        arsort($c);
        $top = (string) array_key_first($c);
        $n = (int) $c[$top];
        // A shape of the whole name kept literally ("sales" five times) is a
        // repeat, not a pattern worth naming; a class must be in it.
        if ($n * 2 < count($locals) || strpos($top, '{') === false) { return null; }
        return ['pattern' => $top, 'count' => $n];
    }
}
