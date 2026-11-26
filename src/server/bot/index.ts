import { Bot, InlineKeyboard } from 'grammy'

/**
 * Creates the Telegram bot. Never send passwords or vault data through chat;
 * the bot only opens the Mini App. With an alpha allowlist, other users get a generic refusal and
 * no launch button.
 */
export function createBot(token: string, webAppUrl?: string, allowedTelegramIds?: ReadonlySet<bigint>): Bot {
  const bot = new Bot(token)

  bot.command('start', async (ctx) => {
    if (allowedTelegramIds && (!ctx.from || !allowedTelegramIds.has(BigInt(ctx.from.id)))) {
      return ctx.reply('Kitty Manager is in a private alpha.')
    }
    if (!webAppUrl) return ctx.reply('Kitty Manager is not configured yet.')
    return ctx.reply('Open your vault:', {
      reply_markup: new InlineKeyboard().webApp('Open Kitty Manager', webAppUrl),
    })
  })

  // Without a handler an exception would stop polling. Log the class only, never the update.
  bot.catch((err) => console.error(`bot handler error: ${err.error instanceof Error ? err.error.name : 'unknown'}`))

  return bot
}
