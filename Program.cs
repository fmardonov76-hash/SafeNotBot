using Telegram.Bot;
using Telegram.Bot.Types;
using VirusTotalNet;
using VirusTotalNet.Results;
using System.Security.Cryptography;

// Токен және API кілттер environment variable-дан оқылады (Railway-да орнатасыз)
var telegramToken = Environment.GetEnvironmentVariable("TELEGRAM_BOT_TOKEN")
    ?? throw new Exception("TELEGRAM_BOT_TOKEN environment variable жоқ!");

var virusTotalKey = Environment.GetEnvironmentVariable("VIRUSTOTAL_API_KEY")
    ?? throw new Exception("VIRUSTOTAL_API_KEY environment variable жоқ!");

var botClient = new TelegramBotClient(telegramToken);
var vt = new VirusTotal(virusTotalKey);

Console.WriteLine("SafeNet Антивирус боты іске қосылды...");

using var cts = new CancellationTokenSource();

botClient.StartReceiving(
    updateHandler: async (bot, update, ct) => {
        if (update.Message is { Document: { } doc } && (doc.FileName?.EndsWith(".apk") ?? false)) {
            await bot.SendMessage(update.Message.Chat.Id, "Файлды талдап жатырмын, күте тұрыңыз...", cancellationToken: ct);

            try {
                // 1. Файлды жүктеп алу (Жаңа нұсқа бойынша)
                using var stream = new MemoryStream();
                var file = await bot.GetFile(doc.FileId, ct);
                await bot.DownloadFile(file.FilePath!, stream, ct);
                
                // 2. Файлдың SHA256 хэшін есептеу
                byte[] fileBytes = stream.ToArray();
                byte[] hashBytes = SHA256.HashData(fileBytes);
                string fileHash = BitConverter.ToString(hashBytes).Replace("-", "");

                // 3. VirusTotal-дан тексеру
                FileReport report = await vt.GetFileReportAsync(fileHash);

                if (report != null && report.Positives > 0) {
                    await bot.SendMessage(update.Message.Chat.Id, $"⚠️ ҚАУІПТІ! {report.Positives} антивирус бұл файлдан қауіп тапты!", cancellationToken: ct);
                } else {
                    await bot.SendMessage(update.Message.Chat.Id, "✅ ТАЗА! VirusTotal базасында ешқандай қауіп анықталмаған.", cancellationToken: ct);
                }
            }
            catch (Exception ex) {
                await bot.SendMessage(update.Message.Chat.Id, "Тексеру кезінде қате шықты: " + ex.Message, cancellationToken: ct);
            }
        }
        else if (update.Message?.Text != null) {
            await bot.SendMessage(update.Message.Chat.Id, "Маған тексеру үшін .apk файлын жіберіңіз.", cancellationToken: ct);
        }
    },
    errorHandler: async (bot, ex, ct) => {
        Console.WriteLine("Қате: " + ex.Message);
        await Task.CompletedTask;
    },
    cancellationToken: cts.Token
);

await Task.Delay(-1);