namespace SteamPrefill.Handlers.Steam
{
    public static class SteamChartsService
    {
        /// <summary>
        /// https://steamapi.xpaw.me/#ISteamChartsService/GetMostPlayedGames
        /// </summary>
        public static async Task<List<MostPlayedGame>> MostPlayedByDailyPlayersAsync(
            IAnsiConsole ansiConsole,
            CancellationToken cancellationToken = default)
        {
            using var httpClient = new HttpClient
            {
                Timeout = TimeSpan.FromSeconds(15)
            };

            return await MostPlayedByDailyPlayersAsync(ansiConsole, httpClient, cancellationToken);
        }

        internal static async Task<List<MostPlayedGame>> MostPlayedByDailyPlayersAsync(
            IAnsiConsole ansiConsole,
            HttpClient httpClient,
            CancellationToken cancellationToken)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("https://api.steampowered.com/ISteamChartsService/GetMostPlayedGames/v1/"));
                // Buffered rather than read from headers only.  The whole body is read into a string on the line
                // below regardless, and HttpClient.Timeout stops counting once the headers arrive, so streaming
                // the body would leave it unbounded against a server that answers and then goes quiet.
                using var response = await httpClient.SendAsync(request, cancellationToken);
                response.EnsureSuccessStatusCode();

                var responseContent = await response.Content.ReadAsStringAsync(cancellationToken);
                List<MostPlayedGame> topGames = JsonSerializer.Deserialize(responseContent, SerializationContext.Default.GetMostPlayedGamesResponse)
                                                              .response
                                                              .Ranks
                                                              .OrderBy(e => e.Rank)
                                                              .ToList();
                return topGames;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception e)
            {
                ansiConsole.LogMarkupLine(Red("The most played games could not be read, so this prefill run ends without a download."));
                throw new SteamConnectionException(SteamFailure.GameDetailsUnavailable, e);
            }
        }
    }

    #region Models

    public sealed class GetMostPlayedGamesResponse
    {
        public Response response { get; set; }
    }

    [SuppressMessage("Usage", "CA2227:Change to be read-only by removing property setter", Justification = "Properties must have setters for source generator deserializer to work")]
    public sealed class Response
    {
        [JsonPropertyName("ranks")]
        public List<MostPlayedGame> Ranks { get; set; }
    }

    public sealed class MostPlayedGame
    {
        [JsonPropertyName("rank")]
        public int Rank { get; set; }

        [JsonPropertyName("appid")]
        public uint AppId { get; set; }

        public override string ToString()
        {
            return $"{AppId} - {Rank}";
        }
    }

    #endregion
}
