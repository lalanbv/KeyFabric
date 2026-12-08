using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using JsonDocument fixtures = JsonDocument.Parse(File.ReadAllBytes(RequestVectorPath()));
JsonElement fixtureRoot = fixtures.RootElement;
JsonElement vectors = fixtureRoot.GetProperty("vectors");
if (!fixtureRoot.GetProperty("revision").ValueEquals("credential-requests-3") || vectors.GetArrayLength() == 0)
{
    Console.Error.WriteLine("C#: incompatible or empty fixture set");
    return 1;
}

byte[] macKey = Convert.FromHexString(fixtureRoot.GetProperty("testMacKeyHex").GetString()!);
int mismatches = 0;
foreach (JsonElement vector in vectors.EnumerateArray())
{
    byte[] prefix = Convert.FromHexString(vector.GetProperty("prefixHex").GetString()!);
    byte[] body = ReadFixtureBody(vector);
    Dictionary<string, string> actual = Evaluate(prefix, body, macKey);
    JsonElement expected = vector.GetProperty("expect");
    if (expected.GetPropertyCount() != actual.Count || !expected.EnumerateObject().All(property =>
        actual.TryGetValue(property.Name, out string? value) && property.Value.ValueEquals(value)))
    {
        Console.Error.WriteLine($"C#: mismatch in {vector.GetProperty("name").GetString()}");
        mismatches++;
    }
}

Console.WriteLine($"C#: {vectors.GetArrayLength() - mismatches}/{vectors.GetArrayLength()} request vectors passed");
return mismatches > 0 ? 1 : 0;

static string RequestVectorPath([CallerFilePath] string sourcePath = "") =>
    Path.Combine(Path.GetDirectoryName(sourcePath)!, "..", "..", "Contracts", "keyfabric", "0", "request-vectors.json");

static byte[] ReadFixtureBody(JsonElement vector)
{
    byte[] body = vector.TryGetProperty("bodyHex", out JsonElement raw)
        ? Convert.FromHexString(raw.GetString()!)
        : Encoding.UTF8.GetBytes(vector.GetProperty("body").GetString()!);
    if (!vector.TryGetProperty("padAfterOpen", out JsonElement count))
        return body;

    int padding = count.GetInt32();
    byte[] padded = new byte[body.Length + padding];
    padded[0] = body[0];
    padded.AsSpan(1, padding).Fill((byte)' ');
    body.AsSpan(1).CopyTo(padded.AsSpan(1 + padding));
    return padded;
}

static Dictionary<string, string> Evaluate(byte[] prefix, byte[] body, byte[] macKey)
{
    if (prefix.Length != 4)
        return new() { ["error"] = "BAD_REQUEST" };
    uint declared = BinaryPrimitives.ReadUInt32BigEndian(prefix);
    if (declared > 16384)
        return new() { ["error"] = "LIMIT_EXCEEDED" };
    if (declared != body.Length || declared == 0 || body[0] != '{' || body[^1] != '}')
        return new() { ["error"] = "BAD_REQUEST" };

    try
    {
        _ = new UTF8Encoding(false, true).GetCharCount(body);
        using JsonDocument document = JsonDocument.Parse(body, new JsonDocumentOptions
        {
            MaxDepth = 6,
            AllowDuplicateProperties = false
        });
        return Decode(document.RootElement, macKey);
    }
    catch (Exception error) when (error is JsonException or DecoderFallbackException or InvalidOperationException)
    {
        return new() { ["error"] = "BAD_REQUEST" };
    }
}

static Dictionary<string, string> Decode(JsonElement request, byte[] macKey)
{
    RequireFields(request, "id", "method", "instanceId", "epoch", "profileId", "slotId", "grantId", "params");
    ReadVersion(request.GetProperty("id"), nonzero: true);
    byte[] instance = ReadId(request.GetProperty("instanceId"));
    byte[] epoch = ReadId(request.GetProperty("epoch"));
    string profile = ReadString(request.GetProperty("profileId"));
    if (profile.Length is < 1 or > 64 || profile.Any(character =>
        !char.IsAsciiLetterOrDigit(character) && character is not ('.' or '_' or '-')))
        throw new JsonException();
    byte[] slot = ReadId(request.GetProperty("slotId"));
    byte[] grant = ReadId(request.GetProperty("grantId"));
    string method = ReadString(request.GetProperty("method"));
    JsonElement parameters = request.GetProperty("params");
    Dictionary<string, string> result = new() { ["method"] = method };

    switch (method)
    {
        case "BindTarget":
        case "GetSlot":
            RequireFields(parameters);
            return result;
        case "GetKey":
            RequireFields(parameters, "readId", "expectedCredentialRev");
            ReadId(parameters.GetProperty("readId"));
            if (ReadVersion(parameters.GetProperty("expectedCredentialRev"), nonzero: true) == ulong.MaxValue)
                throw new JsonException();
            return result;
        case "GetOperation":
            RequireFields(parameters, "seq");
            ReadVersion(parameters.GetProperty("seq"), nonzero: true);
            return result;
        case "Acquire":
            RequireFields(parameters, "seq", "ifRev", "mode", "ttlMs", "apiKey");
            break;
        case "Rotate":
            RequireFields(parameters, "seq", "ifRev", "leaseId", "apiKey");
            break;
        case "Renew":
            RequireFields(parameters, "seq", "ifRev", "leaseId", "ttlMs");
            break;
        case "Release":
            RequireFields(parameters, "seq", "ifRev", "leaseId");
            break;
        default:
            throw new JsonException();
    }

    ulong sequence = ReadVersion(parameters.GetProperty("seq"), nonzero: true);
    ulong revision = ReadVersion(parameters.GetProperty("ifRev"));
    byte? mode = method == "Acquire" ? ReadMode(parameters.GetProperty("mode")) : null;
    byte[]? lease = method != "Acquire" ? ReadId(parameters.GetProperty("leaseId")) : null;
    uint? ttl = method is "Acquire" or "Renew" ? ReadTtl(parameters.GetProperty("ttlMs")) : null;
    string? credential = method is "Acquire" or "Rotate" ? ReadCredential(parameters.GetProperty("apiKey")) : null;

    using MemoryStream canonical = new();
    canonical.Write("keyfabric/0/write\0"u8);
    canonical.Write(instance);
    canonical.Write(epoch);
    WriteSizedAscii(canonical, profile);
    canonical.Write(slot);
    canonical.Write(grant);
    WriteVersion(canonical, sequence);
    canonical.WriteByte(method switch { "Acquire" => 1, "Rotate" => 2, "Renew" => 3, "Release" => 4, _ => throw new JsonException() });
    WriteVersion(canonical, revision);
    if (mode is byte modeTag)
        canonical.WriteByte(modeTag);
    if (lease is not null)
        canonical.Write(lease);
    if (ttl is uint milliseconds)
    {
        Span<byte> data = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(data, milliseconds);
        canonical.Write(data);
    }
    if (credential is not null)
        WriteSizedAscii(canonical, credential);

    byte[] bytes = canonical.ToArray();
    result["canonicalHex"] = Convert.ToHexStringLower(bytes);
    result["macHex"] = Convert.ToHexStringLower(HMACSHA256.HashData(macKey, bytes));
    return result;
}

static void RequireFields(JsonElement value, params string[] fields)
{
    if (value.ValueKind != JsonValueKind.Object || value.GetPropertyCount() != fields.Length ||
        !fields.All(field => value.TryGetProperty(field, out _)))
        throw new JsonException();
}

static string ReadString(JsonElement value)
{
    if (value.ValueKind != JsonValueKind.String)
        throw new JsonException();
    try
    {
        return value.GetString()!;
    }
    catch (InvalidOperationException)
    {
        throw new JsonException();
    }
}

static ulong ReadVersion(JsonElement value, bool nonzero = false)
{
    string text = ReadString(value);
    if (text.Length == 0 || (text.Length > 1 && text[0] == '0') || text.Any(character => !char.IsAsciiDigit(character)) ||
        !ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out ulong number) || (nonzero && number == 0))
        throw new JsonException();
    return number;
}

static byte[] ReadId(JsonElement value)
{
    string text = ReadString(value);
    byte[] decoded = new byte[16];
    if (text.Length != 22 || !Convert.TryFromBase64String(text.Replace('-', '+').Replace('_', '/') + "==", decoded, out int count) ||
        count != decoded.Length || text != Convert.ToBase64String(decoded).TrimEnd('=').Replace('+', '-').Replace('/', '_'))
        throw new JsonException();
    return decoded;
}

static byte ReadMode(JsonElement value) => ReadString(value) switch
{
    "unleased" => 0,
    "replace" => 1,
    _ => throw new JsonException()
};

static string ReadCredential(JsonElement value)
{
    string text = ReadString(value);
    if (text.Length is < 1 or > 4096 || text.Any(character => character is < '!' or > '~'))
        throw new JsonException();
    return text;
}

static uint ReadTtl(JsonElement value)
{
    if (value.ValueKind != JsonValueKind.Number || !value.TryGetUInt32(out uint milliseconds) || milliseconds is < 1000 or > 900000)
        throw new JsonException();
    return milliseconds;
}

static void WriteVersion(Stream output, ulong number)
{
    Span<byte> data = stackalloc byte[8];
    BinaryPrimitives.WriteUInt64BigEndian(data, number);
    output.Write(data);
}

static void WriteSizedAscii(Stream output, string text)
{
    Span<byte> length = stackalloc byte[2];
    BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)text.Length));
    output.Write(length);
    output.Write(Encoding.ASCII.GetBytes(text));
}
