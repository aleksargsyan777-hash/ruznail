// Вход мастера и сброс пароля через Telegram. Данные хранятся в Netlify Blobs, снаружи их прочитать нельзя.
import crypto from "node:crypto";

const MIN = 60e3, HOUR = 3600e3;

const sha = (s) =>
  crypto.createHash("sha256").update(s).digest("hex");

const keyHash = (login, pw, salt) =>
  crypto.scryptSync(
    String(login).trim().toLowerCase() + "|" + pw,
    salt,
    32
  ).toString("hex");

const same = (a, b) => {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

const out = (o, status = 200) =>
  new Response(JSON.stringify(o), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });

export async function handle(req, d) {
  if (req.method !== "POST")
    return out({ error: "Метод не поддерживается" }, 405);

  let b;

  try {
    b = await req.json();
  } catch (e) {
    return out({ error: "Некорректный запрос" }, 400);
  }

  const { store, send } = d;
  const t = (d.now || Date.now)();
  const act = b && b.action;

  const creds = await store.get("creds", { type: "json" });
  const has = !!(creds && creds.salt && creds.hash);

  if (act === "status")
    return out({ exists: has });

  if (act === "login") {
    const fails = ((await store.get("fails", { type: "json" })) || [])
      .filter((x) => t - x < 15 * MIN);

    if (fails.length >= 8)
      return out(
        { error: "Слишком много попыток. Подождите 15 минут." },
        429
      );

    const ok =
      has &&
      b.login &&
      b.password &&
      same(
        keyHash(b.login, b.password, creds.salt),
        creds.hash
      );

    if (!ok) {
      fails.push(t);
      await store.setJSON("fails", fails);

      return out(
        { error: "Неверный логин или пароль" },
        401
      );
    }

    await store.setJSON("fails", []);

    return out({ ok: true });
  }

  if (act === "code") {
    const sends = ((await store.get("sends", { type: "json" })) || [])
      .filter((x) => t - x < HOUR);

    if (
      sends.length &&
      t - sends[sends.length - 1] < MIN
    ) {
      return out(
        {
          error:
            "Код уже отправлен. Подождите минуту и попробуйте снова."
        },
        429
      );
    }

    if (sends.length >= 5) {
      return out(
        {
          error:
            "Слишком много запросов кода. Попробуйте через час."
        },
        429
      );
    }

    const code = String(
      crypto.randomInt(0, 10000)
    ).padStart(4, "0");

    const salt = crypto.randomBytes(8).toString("hex");

    await store.setJSON("code", {
      salt,
      h: sha(salt + code),
      exp: t + 5 * MIN,
      tries: 0
    });

    try {
      await send(
        "Код для входа мастера в «Ноготки»: " +
          code +
          "\nДействует 5 минут. Если вы его не запрашивали, никому его не сообщайте."
      );
    } catch (e) {
      await store.delete("code");

      return out(
        {
          error:
            "Ошибка Telegram: " +
            String(e.message || e)
        },
        502
      );
    }

    sends.push(t);
    await store.setJSON("sends", sends);

    return out({ ok: true });
  }

  if (act === "reset") {
    const login = String(b.login || "").trim();
    const pw = String(b.password || "");

    if (
      !login ||
      login.length > 40 ||
      pw.length < 6 ||
      pw.length > 60
    ) {
      return out(
        {
          error:
            "Логин обязателен, пароль от 6 до 60 символов"
        },
        400
      );
    }

    const c = await store.get("code", { type: "json" });

    if (!c || c.exp < t) {
      return out(
        {
          error:
            "Код не найден или истёк. Отправьте новый."
        },
        400
      );
    }

    if (
      !same(
        sha(c.salt + String(b.code || "").trim()),
        c.h
      )
    ) {
      c.tries = (c.tries || 0) + 1;

      if (c.tries >= 3) {
        await store.delete("code");

        return out(
          {
            error:
              "Код неверный. Попытки закончились, отправьте новый код."
          },
          400
        );
      }

      await store.setJSON("code", c);

      return out(
        {
          error:
            "Неверный код. Осталось попыток: " +
            (3 - c.tries)
        },
        400
      );
    }

    await store.delete("code");

    const salt = crypto.randomBytes(16).toString("hex");

    await store.setJSON("creds", {
      salt,
      hash: keyHash(login, pw, salt)
    });

    await store.setJSON("fails", []);

    return out({
      ok: true,
      first: !has
    });
  }

  return out(
    { error: "Неизвестное действие" },
    400
  );
}

export default async (req) => {
  try {
    const { getStore } = await import("@netlify/blobs");

    const clean = (v) => String(v || "").trim().replace(/^["']+|["']+$/g, "").trim();
    const token = clean(process.env.TELEGRAM_BOT_TOKEN);
    const chat = clean(process.env.TELEGRAM_CHAT_ID);
    const tokenOk = /^\d{6,12}:[A-Za-z0-9_-]{30,40}$/.test(token);

    const send = async (text) => {
      if (!token || !chat) {
        throw new Error(
          "TELEGRAM_BOT_TOKEN или TELEGRAM_CHAT_ID не настроены"
        );
      }

      const r = await fetch(
        "https://api.telegram.org/bot" +
          token +
          "/sendMessage",
        {
          method: "POST",
          headers: {
            "content-type": "application/json"
          },
          body: JSON.stringify({
            chat_id: chat,
            text
          })
        }
      );

      if (!r.ok) {
        let details = "";

        try {
          const data = await r.json();

          if (data && data.description) {
            details = data.description;
          }
        } catch (e) {
          details = "";
        }

        throw new Error(
          "Telegram HTTP " +
            r.status +
            (details ? ": " + details : "") +
            " [токен: " + token.length + " симв., формат " + (tokenOk ? "ок" : "НЕ ок") +
            "; чат: " + chat.length + " симв.]"
        );
      }
    };

    return await handle(req, {
      store: getStore({
        name: "ruznail-master",
        consistency: "strong"
      }),
      send
    });
  } catch (e) {
    return out(
      {
        error:
          "Ошибка сервера. Попробуйте позже."
      },
      500
    );
  }
};
  
