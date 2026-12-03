using System.Text;
using System.Xml;

namespace KeePassXC.Kdbx;

// Do not replace malformed UTF-16 with U+FFFD, particularly in credentials.
// Protected values are binary UTF-8 in XML and may contain non-XML characters.
internal static class StrictText
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    internal static byte[] Encode(string value)
    {
        try { return Utf8.GetBytes(value); }
        catch (EncoderFallbackException)
        {
            throw KdbxFailure.Mark(KdbxErrorCode.Format, "Invalid KDBX text encoding.");
        }
    }

    internal static void Validate(string value, bool protectedValue)
    {
        try
        {
            if (protectedValue) _ = Utf8.GetByteCount(value);
            else _ = XmlConvert.VerifyXmlChars(value);
        }
        catch (Exception error) when (error is EncoderFallbackException or XmlException)
        {
            // Neither the original character nor its context belongs in diagnostics.
            throw KdbxFailure.Mark(KdbxErrorCode.Format, "Invalid KDBX text encoding.");
        }
    }
}
