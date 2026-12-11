/**
 * KoteitoVPN — зеркало подписок на Cloudflare Workers.
 *
 * Версия 1: быстрый и надёжный «мост» для скачивания файлов подписки на телефон,
 * когда сотовый интернет медленный и raw.githubusercontent.com качается плохо.
 *
 * ЭТО НЕ ПРОКСИ. Воркер просто отдаёт маленький текстовый файл (десятки килобайт)
 * из кэша на границе сети Cloudflare — это обычное кэширующее веб-приложение,
 * полностью разрешённое правилами Cloudflare (для сравнения: бесплатный лимит —
 * 100 000 запросов в сутки, телефону нужно несколько запросов в день).
 * VPN-трафик через воркер НЕ идёт, поэтому бан аккаунту не грозит.
 *
 * Как поставить: dash.cloudflare.com → Workers & Pages → Create Worker →
 * вставить этот файл целиком → Deploy. Адреса:
 *   https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/sub            — основная подписка
 *   https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/sub_cellular   — сотовая подписка
 *   https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/ads            — блокировщик рекламы (txt)
 *   https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/ads_srs        — блокировщик рекламы (.srs)
 *   https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/frag           — мобильный обход (json)
 *
 * Кэш на границе сети живёт 5 минут — свежесть подписки (обновляется каждый час)
 * почти не теряется, а повторные скачивания летают.
 */

const UPSTREAM = "https://raw.githubusercontent.com/KOTETO-stack/KoteitoVPN/main/";

// Короткий путь воркера -> путь к файлу в репозитории
const FILES = {
  "/sub": "output/subscription.txt",
  "/sub_cellular": "output/subscription_cellular.txt",
  "/ads": "output/ad_block_rules.txt",
  "/ads_srs": "output/ad_block_rules.srs",
  "/frag": "output/subscription_frag_mobile.json",
};

// Кэш границы сети (в секундах). 300 = 5 минут.
const EDGE_TTL = 300;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = FILES[url.pathname];

    if (!path) {
      return new Response(
        "KoteitoVPN зеркало. Доступные пути:\n" +
          Object.keys(FILES).map((p) => "  " + p).join("\n") +
          "\n",
        { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8" } }
      );
    }

    // 1. Сначала пробуем кэш на границе сети Cloudflare
    const cache = caches.default;
    let response = await cache.match(request);

    if (!response) {
      // 2. Нет в кэше — качаем с GitHub (один раз на ближайшем сервере CF)
      let upstream;
      try {
        upstream = await fetch(UPSTREAM + path, {
          cf: { cacheTtl: EDGE_TTL, cacheEverything: true },
        });
      } catch (e) {
        return new Response("GitHub недоступен, попробуй позже", {
          status: 502,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      }

      response = new Response(upstream.body, upstream);
      response.headers.set("Cache-Control", "public, max-age=" + EDGE_TTL);
      response.headers.set("X-Mirror", "koteito-cf");

      // Кладём в кэш, не блокируя ответ
      ctx.waitUntil(cache.put(request, response.clone()));
    }

    return response;
  },
};
