/**
 * KoteitoVPN — зеркало подписок на Cloudflare Workers. Версия 2.
 *
 * Быстрый и надёжный «мост» для скачивания файлов подписки на телефон,
 * когда сотовый интернет медленный и raw.githubusercontent.com качается плохо.
 *
 * ЭТО НЕ ПРОКСИ. Воркер просто отдаёт маленький текстовый файл (десятки килобайт)
 * — это обычное кэширующее веб-приложение, разрешённое правилами Cloudflare.
 * VPN-трафик через воркер НЕ идёт, поэтому бан аккаунту не грозит.
 *
 * Что нового в версии 2 (почему подписки «не обновлялись»):
 *  - раньше у ответа GitHub была СВОЯ кэш-надстройка (cf.cacheTtl/cacheEverything),
 *    и Cloudflare мог подолгу отдавать устаревший файл поверх нашего кэша;
 *    теперь upstream качается всегда свежим (cacheTtl: 0);
 *  - свежесть контролируем сами: кэш «свежий» 5 минут (EDGE_TTL), потом
 *    фоново обновляется с GitHub (отдаём сразу, не ждём);
 *  - FAILOVER: если GitHub недоступен, воркер отдаёт последнюю рабочую копию из
 *    кэша (хранится 7 дней) с заголовком X-Mirror-Stale: 1 — подписка никогда
 *    не «умирает» из-за сбоя GitHub.
 *  - принудительное обновление: добавить к адресу ?refresh=1
 *    (например https://ИМЯ.workers.dev/sub?refresh=1 — скачает с GitHub прямо сейчас).
 *
 * Как поставить: dash.cloudflare.com → Workers & Pages → Create Worker →
 * вставить этот файл целиком → Deploy. Адреса:
 *   https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/sub            — основная подписка
 *   https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/sub_cellular   — сотовая подписка
 *   https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/ads            — блокировщик рекламы (txt)
 *   https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/ads_srs        — блокировщик рекламы (.srs)
 *   https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/frag           — мобильный обход (json)
 *   https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/status         — проверка, жив ли воркер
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

// Сколько секунд копия в кэше считается свежей (5 минут).
const EDGE_TTL = 300;
// Сколько секунд храним резервную копию в кэше (7 дней) — она отдаётся,
// если GitHub вдруг недоступен.
const KEEP_TTL = 7 * 24 * 3600;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/status") {
      return new Response("OK: koteito mirror v2\n", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    const path = FILES[url.pathname];
    if (!path) {
      return new Response(
        "KoteitoVPN зеркало. Доступные пути:\n" +
          Object.keys(FILES).map((p) => "  " + p).join("\n") +
          "\n  /status\n  ?refresh=1 — принудительно обновить с GitHub\n",
        { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8" } }
      );
    }

    const force = url.searchParams.get("refresh") === "1";
    const cache = caches.default;
    const cached = force ? null : await cache.match(request);

    if (cached) {
      const fetchedAt = Number(cached.headers.get("X-Mirror-Fetch-At") || 0);
      const age = Math.floor(Date.now() / 1000) - fetchedAt;
      if (age < EDGE_TTL) {
        return cached; // свежая копия — отдаём сразу
      }
      // Копия устарела: отдаём её же, не заставляя ждать, и параллельно
      // тихо обновляем с GitHub — следующий запрос получит уже свежую.
      ctx.waitUntil(refresh(request, path, cache));
      const stale = new Response(cached.body, cached);
      stale.headers.set("X-Mirror-Stale", "1");
      return stale;
    }

    // В кэше пусто — качаем с GitHub прямо сейчас.
    return refresh(request, path, cache);
  },
};

// Качает свежий файл с GitHub и кладёт в кэш. При сбое отдаёт резервную
// копию из кэша (даже просроченную) — подписка остаётся рабочей.
async function refresh(request, path, cache) {
  try {
    const upstream = await fetch(UPSTREAM + path, {
      cf: { cacheTtl: 0, cacheEverything: false }, // без промежуточного кэша CF
      headers: { "Cache-Control": "no-cache" },
    });
    if (!upstream.ok) {
      throw new Error("upstream status " + upstream.status);
    }
    const response = new Response(upstream.body, upstream);
    // В кэше храним долго (резерв на случай падения GitHub),
    // а свежесть контролируем сами по X-Mirror-Fetch-At.
    response.headers.set("Cache-Control", "public, max-age=" + KEEP_TTL);
    response.headers.set("X-Mirror", "koteito-cf-v2");
    response.headers.set("X-Mirror-Fetch-At", String(Math.floor(Date.now() / 1000)));
    await cache.put(request, response.clone());
    return response;
  } catch (e) {
    const stale = await cache.match(request);
    if (stale) {
      const r = new Response(stale.body, stale);
      r.headers.set("X-Mirror-Stale", "1");
      return r;
    }
    return new Response(
      "GitHub недоступен, резервной копии пока нет — попробуй позже",
      { status: 502, headers: { "Content-Type": "text/plain; charset=utf-8" } }
    );
  }
}
