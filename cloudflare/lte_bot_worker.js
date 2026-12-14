/**
 * KoteitoVPN — воркер второго бота (замеры LTE) для Cloudflare Workers. Версия 2.
 *
 * ЗАЧЕМ: чтобы бот отвечал МГНОВЕННО. Telegram сам присылает сообщение сюда
 * (webhook), воркер тут же отвечает «принял», запускает обработку на GitHub
 * и полный ответ (какой сервер записан) приходит через ~минуту.
 *
 * Как это работает:
 *   Telegram → этот воркер → 1) мгновенный ответ тебе «📥 Принял»
 *                           2) запуск workflow lte_bot.yml на GitHub
 *   GitHub → обработка сообщения (замеры/подтверждения) → полный ответ в Telegram.
 *
 * КАК ПОСТАВИТЬ (5 минут):
 *   1. dash.cloudflare.com → Workers & Pages → Create Worker → вставить этот файл → Deploy.
 *   2. Settings → Variables and Secrets — добавить переменные (тип Secret):
 *        LTE_BOT_TOKEN  — токен второго бота от @BotFather (обязательно)
 *        GITHUB_TOKEN   — GitHub PAT с правами repo + workflow (обязательно)
 *        LTE_BOT_ALLOWED— твой Telegram id (можно несколько через запятую; можно
 *                         не задавать, если уже есть TELEGRAM_CHAT_ID)
 *        WEBHOOK_SECRET — любое секретное слово (придумай сам, например
 *                         «koteito-море-725»); защищает воркер от чужих запросов
 *        (необязательно) GITHUB_REPO = KOTETO-stack/KoteitoVPN,
 *                        GITHUB_WORKFLOW = lte_bot.yml — уже по умолчанию.
 *   3. Подключить Telegram: открыть в браузере (один раз):
 *        https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/install?secret=ТВОЁ_СЕКРЕТНОЕ_СЛОВО
 *      Увидишь «webhook установлен» — всё, бот отвечает мгновенно.
 *   4. Проверка: https://ИМЯ-ВОРКЕРА.поддомен.workers.dev/check?secret=ТВОЁ_СЕКРЕТНОЕ_СЛОВО
 *
 * ЭТО НЕ ПРОКСИ и не VPN: воркер только пересылает маленькие текстовые сообщения
 * бота — обычная автоматизация, разрешённая правилами Cloudflare.
 */

const DEFAULT_REPO = "KOTETO-stack/KoteitoVPN";
const DEFAULT_WORKFLOW = "lte_bot.yml";

function config(env) {
  const cfg = {
    token: env.LTE_BOT_TOKEN || env.TELEGRAM_BOT_TOKEN || env.BOT_TOKEN || "",
    gh: env.GITHUB_TOKEN || env.GH_TOKEN || env.GH_PAT || "",
    allowed: (env.LTE_BOT_ALLOWED || env.TELEGRAM_CHAT_ID || "")
      .split(",").map((s) => s.trim()).filter(Boolean),
    secret: env.WEBHOOK_SECRET || "",
    open: env.LTE_BOT_OPEN === "1",
    repo: env.GITHUB_REPO || DEFAULT_REPO,
    workflow: env.GITHUB_WORKFLOW || DEFAULT_WORKFLOW,
  };
  // 1.5: fallback на общий TELEGRAM_BOT_TOKEN оставлен специально (чтобы бот
  // владельца не молчал, если LTE_BOT_TOKEN не заведён в воркере), но Kilo верно
  // заметил, что такой fallback надо делать заметным. Значение токена НЕ печатаем.
  if (!env.LTE_BOT_TOKEN && cfg.token) {
    console.warn("LTE_BOT_TOKEN не задан — используется fallback-токен (TELEGRAM_BOT_TOKEN/BOT_TOKEN)");
  }
  return cfg;
}

function tgUrl(token, method) {
  return "https://api.telegram.org/bot" + token + "/" + method;
}

async function tg(token, method, payload) {
  const r = await fetch(tgUrl(token, method), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await r.json().catch(() => ({}));
  if (!data.ok) throw new Error("Telegram " + method + ": " + (data.description || r.status));
  return data.result;
}

function isAllowed(cfg, msg) {
  // Явный открытый режим — только если владелец сам выставил LTE_BOT_OPEN=1.
  // Без allowlist — ЗАКРЫТО (fail-closed): незнакомец не запускает workflow.
  if (cfg.open) return true;
  if (!cfg.allowed.length) return false;
  const who = [String((msg.from || {}).id || ""), String((msg.chat || {}).id || "")];
  return who.some((id) => cfg.allowed.includes(id));
}

async function dispatchWorkflow(cfg, update) {
  const r = await fetch(
    "https://api.github.com/repos/" + cfg.repo + "/actions/workflows/" + cfg.workflow + "/dispatches",
    {
      method: "POST",
      headers: {
        "Authorization": "Bearer " + cfg.gh,
        "Accept": "application/vnd.github+json",
        "User-Agent": "koteito-lte-worker",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ref: "main", inputs: { update: JSON.stringify(update) } }),
    }
  );
  if (r.status !== 204) {
    throw new Error("GitHub dispatch: " + r.status + " " + (await r.text()).slice(0, 200));
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const cfg = config(env);

    // Установка/проверка webhook (просто открыть ссылку в браузере)
    if (url.pathname === "/install" || url.pathname === "/check") {
      if (!cfg.secret || url.searchParams.get("secret") !== cfg.secret) {
        return new Response("Неверное секретное слово\n", { status: 403 });
      }
      if (!cfg.token) return new Response("Нет LTE_BOT_TOKEN в настройках воркера\n", { status: 500 });
      try {
        if (url.pathname === "/install") {
          const hookUrl = "https://" + url.host + "/hook?secret=" + encodeURIComponent(cfg.secret);
          await tg(cfg.token, "setWebhook", { url: hookUrl, allowed_updates: ["message"] });
          const info = await tg(cfg.token, "getWebhookInfo", {});
          return new Response("webhook установлен: " + info.url + "\n", { status: 200 });
        }
        const info = await tg(cfg.token, "getWebhookInfo", {});
        return new Response("webhook: " + (info.url || "НЕ УСТАНОВЛЕН") +
          "\nошибок доставки: " + (info.last_error_message || "нет") + "\n", { status: 200 });
      } catch (e) {
        return new Response("Ошибка: " + e.message + "\n", { status: 500 });
      }
    }

    // Основной путь: Telegram присылает сообщение
    if (url.pathname === "/hook" && request.method === "POST") {
      if (!cfg.secret || url.searchParams.get("secret") !== cfg.secret) {
        return new Response("forbidden", { status: 403 });
      }
      let update;
      try {
        update = await request.json();
      } catch (e) {
        return new Response("bad json", { status: 400 });
      }
      const msg = update.message || update.edited_message || {};
      const chatId = (msg.chat || {}).id;
      const text = (msg.text || msg.caption || "").slice(0, 80);

      // Запуск обработки на GitHub — в фоне, чтобы не задерживать ответ Telegram.
      // Только для разрешённых отправителей (isAllowed), не для любого сообщения боту.
      const permitted = isAllowed(cfg, msg);
      ctx.waitUntil((async () => {
        try {
          if (!permitted) throw new Error("отправитель не в списке разрешённых (LTE_BOT_ALLOWED)");
          if (!cfg.gh) throw new Error("нет GITHUB_TOKEN в настройках воркера");
          await dispatchWorkflow(cfg, update);
        } catch (e) {
          // Сообщить о проблеме сразу, чтобы сообщение не потерялось молча
          if (cfg.token && chatId) {
            try {
              await tg(cfg.token, "sendMessage", {
                chat_id: chatId,
                text: "⚠️ Не смог запустить обработку на GitHub: " + e.message,
              });
            } catch (e2) { /* ничего больше не сделать */ }
          }
        }
      })());

      // Мгновенный ответ человеку (только для своих — остальным ответит бот с GitHub)
      if (cfg.token && chatId && text && permitted) {
        ctx.waitUntil(
          tg(cfg.token, "sendMessage", {
            chat_id: chatId,
            text: "📥 Принял: «" + text + "»\nПишу в журнал, полный ответ через ~минуту.",
          }).catch(() => {})
        );
      }
      return new Response("ok", { status: 200 });
    }

    return new Response(
      "KoteitoVPN воркер бота замеров v2.\n" +
        "Пути: /hook (для Telegram), /install?secret=... , /check?secret=...\n",
      { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8" } }
    );
  },
};
