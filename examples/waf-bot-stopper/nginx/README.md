# Nginx example for WAF Bot Stopper

Copy `waf-bot-stopper.conf.example` to `/etc/nginx/snippets/waf-bot-stopper.conf`. Add the line from `bgtweb-server.include.example` inside the existing public `server {}` for the site.

The snippet sends only the exact root path `/` to WAF. Other locations keep their current routing. The PHP-FPM socket follows the supplied configuration screenshot. Set the site's existing `root` so `$realpath_root/index.php` resolves to its front controller.

The named `@waf_php` location is reached through WAF's `X-Accel-Redirect` response. It is not a public URL.

Run `nginx -t` before reloading Nginx.
