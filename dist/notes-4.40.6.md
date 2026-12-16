# ServerScrub 4.40.6

[4.40.6] - 2026-12-16

### Fixed

- **A request the WAF refused still ran WordPress.** After 4.40.5 the WAF
  refused PEAR's installer with a 403, yet on 40 of 52 WordPress sites the
  visitor got a WordPress redirect that repeated the attack. cPanel shows its
  own page for a 403, at an address that is not a file in the site, so
  WordPress's standard `.htaccess` sent the error page to `index.php`, and
  WordPress ran with the attacker's address. The ModSecurity rule set's
  refusals in Blocking mode took the same route. ServerScrub's WAF config
  now stops any `.htaccess` from rewriting cPanel's error pages. After one of
  ServerScrub's own refusals, it also refuses the error page itself, so a
  site that sends its 403 page to PHP cannot run PHP for it either. Tested
  against Apache, ModSecurity 2.9 and PHP, with the WordPress `.htaccess`
  and cPanel's error pages: before the fix every refused request ran PHP
  (10 of 10 in Blocking, 8 of 8 in Detection only); after it, none did.
  Elementor saves still pass.

### Known limitations

- **One case is still open: Blocking mode, when the ModSecurity rule set refuses
  a request before ServerScrub's own rules do, on a site whose 403 page is its
  own PHP.** That PHP still runs for the refused request. A WAF in Detection
  only is not affected, because the rule set refuses nothing there. The fix is
  planned for 4.41.0.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
