using System.Collections.Concurrent;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using SteamKit2;
using SteamPrefill.Handlers;
using ProductAnswer = SteamKit2.AsyncJobMultiple<SteamKit2.SteamApps.PICSProductInfoCallback>.ResultSet;

namespace SteamPrefill.Test;

// The app texts on Steam's web host, each under the address that names its hash.  The Steam of each test decides
// itself which of them it sends and what is wrong with them.
internal sealed class SteamTexts
{
    private readonly ConcurrentDictionary<string, byte[]> _texts = new();

    internal (byte[] Hash, byte[] Text) Add(uint appId, KeyValue values)
    {
        using var stream = new MemoryStream();
        values.SaveToStream(stream, asBinary: false);
        byte[] hash = SHA1.HashData(stream.ToArray());
        // The hash leaves out the zero byte that ends each text.
        stream.WriteByte(0);
        byte[] text = stream.ToArray();
        _texts[$"/appinfo/{appId}/sha/{Convert.ToHexString(hash).ToLowerInvariant()}.txt.gz"] = text;
        return (hash, text);
    }

    // The text at the address, not zipped, or null when there is none.  The address may name any host.
    internal byte[]? Find(Uri address) => _texts.GetValueOrDefault(address.AbsolutePath);

    internal static byte[] Zip(byte[] text)
    {
        using var zipped = new MemoryStream();
        using (var gzip = new GZipStream(zipped, CompressionMode.Compress, leaveOpen: true))
        {
            gzip.Write(text);
        }
        return zipped.ToArray();
    }

    // Reads the message the way SteamKit2 reads one that came from Steam.
    internal static T Receive<T>(IClientMsg message) where T : CallbackMsg =>
        (T)Activator.CreateInstance(typeof(T), BindingFlags.Instance | BindingFlags.NonPublic, null,
            [new PacketClientMsgProtobuf(message.MsgType, message.Serialize())], null)!;

    // Gives the catalog the test's answers in place of Steam and its web host.
    internal static void Connect(AppInfoHandler catalog,
        Func<List<SteamApps.PICSRequest>, Task<ProductAnswer>> requestProducts,
        Func<List<SteamApps.PICSRequest>, Task<ProductAnswer>> requestHashes,
        HttpClient web)
    {
        DaemonReliabilityTests.PrivateField(catalog, "_requestProductsAsync").SetValue(catalog, requestProducts);
        DaemonReliabilityTests.PrivateField(catalog, "_requestHashesAsync").SetValue(catalog, requestHashes);
        DaemonReliabilityTests.PrivateField(catalog, "_detailsClient").SetValue(catalog, web);
    }
}
