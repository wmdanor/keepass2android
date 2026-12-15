using System;
using System.Collections.Generic;
using System.Linq;
using System.Xml.Linq;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class KdbxXmlAndTemplateRoundTripTests
  {
    [Fact]
    public void AllFiveBuiltInTemplates_RoundTripThroughKdbx4EntryXmlWithExactFidelity()
    {
      var builtIns = ModernTemplateSchema.BuiltInTemplates();
      Assert.Equal(5, builtIns.Count);

      foreach (var builtIn in builtIns)
      {
        var edit = new ModernTemplateDefinitionEdit
        {
          Name = builtIn.Name,
          IconNumber = builtIn.IconNumber,
          CustomIconUuidBytes = builtIn.CustomIconUuidBytes,
          Notes = string.Empty,
          Fields = builtIn.Fields
        };

        Assert.True(ModernTemplateSchema.SerializeTemplateAttributes(edit, out var attrs, out string? error), error);

        // Simulate KDBX4 <Entry> serialization & reload
        string entryUuidBase64 = Convert.ToBase64String(Guid.NewGuid().ToByteArray());
        var entryXml = SerializeKdbx4EntryXml(entryUuidBase64, builtIn.IconNumber, attrs, customData: null);
        var (reloadedIcon, reloadedAttrs, _) = ParseKdbx4EntryXml(entryXml);

        Assert.Equal(builtIn.IconNumber, reloadedIcon);
        Assert.Equal("1", reloadedAttrs[ModernTemplateSchema.TemplateMarkerKey].Value);

        var reparsedSchema = ModernTemplateSchema.ParseTemplateSchema(reloadedAttrs);
        Assert.Equal(builtIn.Fields.Count, reparsedSchema.Count);

        for (int i = 0; i < builtIn.Fields.Count; i++)
        {
          Assert.Equal(builtIn.Fields[i].Key, reparsedSchema[i].Key);
          Assert.Equal(builtIn.Fields[i].Label, reparsedSchema[i].Label);
          Assert.Equal(builtIn.Fields[i].FieldType, reparsedSchema[i].FieldType);
          Assert.Equal(builtIn.Fields[i].IsProtected, reparsedSchema[i].IsProtected);
        }

        // Create an item linked to this template with KeePassXC.CustomFieldOrder and round-trip XML
        var itemAttrs = new Dictionary<string, ModernStringValue>(StringComparer.Ordinal)
        {
          [ModernTemplateSchema.TitleKey] = new() { Value = $"My {builtIn.Name}" },
          [ModernTemplateSchema.TemplateUuidKey] = new() { Value = "49DD48DBFF149445B3392CE90EA75309" },
          ["Extra B"] = new() { Value = "val-b", IsProtected = false },
          ["Extra A"] = new() { Value = "val-a", IsProtected = true }
        };
        foreach (var f in builtIn.Fields.Where(f => f.FieldType != ModernFieldType.Divider))
          itemAttrs[f.Key] = new() { Value = $"sample-{f.Key}", IsProtected = f.IsProtected };

        string customOrderJson = CustomFieldOrderHelper.SerializeOrder(new[] { "Extra B", "Extra A" })!;
        var itemCustomData = new Dictionary<string, string>(StringComparer.Ordinal)
        {
          [ModernTemplateSchema.CustomFieldOrderKey] = customOrderJson
        };

        var itemXml = SerializeKdbx4EntryXml(entryUuidBase64, builtIn.IconNumber, itemAttrs, itemCustomData);
        var (_, reloadedItemAttrs, reloadedCustomData) = ParseKdbx4EntryXml(itemXml);

        string? reloadedOrder = reloadedCustomData.GetValueOrDefault(ModernTemplateSchema.CustomFieldOrderKey);
        var resolved = ModernTemplateSchema.ResolveEntryFields(reloadedItemAttrs, reparsedSchema, reloadedOrder);

        Assert.Equal(ModernTemplateSchema.TitleKey, resolved[0].Key);
        int extraB = resolved.FindIndex(x => x.Key == "Extra B");
        int extraA = resolved.FindIndex(x => x.Key == "Extra A");
        Assert.True(extraB > 0 && extraA == extraB + 1);
        Assert.True(resolved[extraA].IsProtected);
        Assert.False(resolved[extraB].IsProtected);
      }
    }

    [Fact]
    public void LegacyKp2aTemplateFeatures_RoundTripWithoutDataLoss()
    {
      var legacyEdit = new ModernTemplateDefinitionEdit
      {
        Name = "Legacy Membership",
        IconNumber = 19,
        Notes = "Keep legacy fields",
        Fields = new List<ModernTemplateField>
        {
          new() { Key = "Member No", Label = "Member No", FieldType = ModernFieldType.Inline, IsCustom = true },
          new() { Key = ModernTemplateSchema.SpecialExpDateKey, Label = "Expiry", FieldType = ModernFieldType.Date, IsCustom = false },
          new() { Key = ModernTemplateSchema.SpecialTagsKey, Label = "Tags", FieldType = ModernFieldType.Inline, IsCustom = false },
          new() { Key = ModernTemplateSchema.SpecialOverrideUrlKey, Label = "Override", FieldType = ModernFieldType.Url, IsCustom = false }
        }
      };

      Assert.True(ModernTemplateSchema.SerializeTemplateAttributes(legacyEdit, out var attrs, out string? error), error);
      attrs["_etm_position_ConfirmPin"] = new() { Value = "4" };
      attrs["_etm_title_ConfirmPin"] = new() { Value = "Confirm PIN" };
      attrs["_etm_type_ConfirmPin"] = new() { Value = ModernTemplateSchema.SpecialConfirmType };

      var xml = SerializeKdbx4EntryXml(Convert.ToBase64String(Guid.NewGuid().ToByteArray()), 19, attrs, null);
      var (_, reloadedAttrs, _) = ParseKdbx4EntryXml(xml);
      var schema = ModernTemplateSchema.ParseTemplateSchema(reloadedAttrs);

      // @confirm pseudo-field must be excluded, while @exp_date, @tags, @override remain compatible
      Assert.Equal(new[] { "Member No", "@exp_date", "@tags", "@override" }, schema.Select(f => f.Key).ToArray());

      // Both braced hyphenated GUID and 32-char uppercase hex normalize cleanly
      Assert.True(ModernTemplateSchema.TryParseTemplateUuidBytes("{a1b2c3d4-1122-3344-5566-778899aabbcc}", out var bracedBytes));
      Assert.True(ModernTemplateSchema.TryParseTemplateUuidBytes("A1B2C3D4112233445566778899AABBCC", out var hexBytes));
      Assert.Equal(bracedBytes, hexBytes);
    }

    [Fact]
    public void SaveEntryAsTemplate_StripsSecretsTotpPasskeysAndNotes_AndSurvivesXmlRoundTrip()
    {
      var liveEntryAttrs = new Dictionary<string, ModernStringValue>(StringComparer.Ordinal)
      {
        [ModernTemplateSchema.TitleKey] = new() { Value = "Prod AWS" },
        [ModernTemplateSchema.UserNameKey] = new() { Value = "admin@prod.internal" },
        [ModernTemplateSchema.PasswordKey] = new() { Value = "LiveSuperSecret!99", IsProtected = true },
        [ModernTemplateSchema.UrlKey] = new() { Value = "https://console.aws.amazon.com" },
        [ModernTemplateSchema.NotesKey] = new() { Value = "DO NOT SHARE: recovery codes inside" },
        ["Account ID"] = new() { Value = "1234-5678-9012", IsProtected = false },
        ["Access Key Secret"] = new() { Value = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", IsProtected = true },
        ["otp"] = new() { Value = "otpauth://totp/AWS:admin?secret=JBSWY3DPEHPK3PXP", IsProtected = true },
        ["TOTP Seed"] = new() { Value = "JBSWY3DPEHPK3PXP", IsProtected = true },
        ["KPEX_PASSKEY_PRIVATE_KEY_PEM"] = new() { Value = "-----BEGIN PRIVATE KEY-----", IsProtected = true },
        ["KPEX_PASSKEY_CREDENTIAL_ID"] = new() { Value = "cred-id-123" },
        ["KP2A_URL_1"] = new() { Value = "https://signin.aws.amazon.com" }
      };

      string orderJson = CustomFieldOrderHelper.SerializeOrder(new[] { "Access Key Secret", "Account ID" })!;
      var templateEdit = ModernTemplateSchema.BuildTemplateEditFromEntry(
          "Prod AWS",
          iconNumber: 3,
          customIconUuidBytes: null,
          entryAttributes: liveEntryAttrs,
          existingTemplateSchema: null,
          customFieldOrderJson: orderJson);

      Assert.True(ModernTemplateSchema.SerializeTemplateAttributes(templateEdit, out var tmplAttrs, out string? error), error);
      var xml = SerializeKdbx4EntryXml(Convert.ToBase64String(Guid.NewGuid().ToByteArray()), 3, tmplAttrs, null);
      var (_, reloadedAttrs, _) = ParseKdbx4EntryXml(xml);

      // Live secrets, TOTP keys, passkey keys, and personal notes must NEVER leak into template defaults
      Assert.Equal(string.Empty, reloadedAttrs[ModernTemplateSchema.NotesKey].Value);
      Assert.False(reloadedAttrs.ContainsKey(ModernTemplateSchema.PasswordKey));
      Assert.False(reloadedAttrs.ContainsKey("Access Key Secret"));
      Assert.False(reloadedAttrs.ContainsKey("otp"));
      Assert.False(reloadedAttrs.ContainsKey("TOTP Seed"));
      Assert.False(reloadedAttrs.ContainsKey("KPEX_PASSKEY_PRIVATE_KEY_PEM"));

      var parsedFields = ModernTemplateSchema.ParseTemplateSchema(reloadedAttrs);
      Assert.All(parsedFields, f => Assert.Equal(string.Empty, f.DefaultValue));
      Assert.DoesNotContain(parsedFields, f => f.Key == "otp" || f.Key == "KPEX_PASSKEY_PRIVATE_KEY_PEM");

      int secretPos = parsedFields.FindIndex(f => f.Key == "Access Key Secret");
      int accPos = parsedFields.FindIndex(f => f.Key == "Account ID");
      Assert.True(secretPos >= 0 && accPos == secretPos + 1);
      Assert.True(parsedFields[secretPos].IsProtected);
    }

    [Theory]
    [InlineData("JBSWY3DPEHPK3PXP", 6, 30, OtpAlgorithm.Sha1, false)]
    [InlineData("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 8, 60, OtpAlgorithm.Sha256, false)]
    [InlineData("MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U", 8, 45, OtpAlgorithm.Sha512, false)]
    [InlineData("JBSWY3DPEHPK3PXP", 5, 30, OtpAlgorithm.Sha1, true)]
    public void OtpUriHelper_BuildsAndReparsesAcrossAllAlgorithmsAndSteam(
        string secret, int digits, int period, OtpAlgorithm algorithm, bool isSteam)
    {
      var cfg = new ParsedOtpConfig
      {
        Issuer = "Acme Vault",
        AccountName = "ada@acme.test",
        Secret = secret,
        Digits = digits,
        Period = period,
        Algorithm = algorithm,
        IsSteam = isSteam
      };

      string uri = OtpUriHelper.BuildOtpAuthUri("Acme", "ada@acme.test", cfg);
      Assert.True(OtpUriHelper.TryParseInput(uri, out var reparsed, out string? error), error);
      Assert.Equal(secret, reparsed.Secret);
      Assert.Equal(digits, reparsed.Digits);
      Assert.Equal(period, reparsed.Period);
      Assert.Equal(algorithm, reparsed.Algorithm);
      Assert.Equal(isSteam, reparsed.IsSteam);
    }

    private static XElement SerializeKdbx4EntryXml(
        string uuidBase64,
        int iconId,
        IReadOnlyDictionary<string, ModernStringValue> strings,
        IReadOnlyDictionary<string, string>? customData)
    {
      var entryEl = new XElement("Entry",
          new XElement("UUID", uuidBase64),
          new XElement("IconID", iconId));

      foreach (var kv in strings)
      {
        var valueEl = new XElement("Value", kv.Value.Value);
        if (kv.Value.IsProtected)
          valueEl.SetAttributeValue("ProtectInMemory", "True");
        entryEl.Add(new XElement("String",
            new XElement("Key", kv.Key),
            valueEl));
      }

      if (customData != null && customData.Count > 0)
      {
        var customEl = new XElement("CustomData");
        foreach (var kv in customData)
        {
          customEl.Add(new XElement("Item",
              new XElement("Key", kv.Key),
              new XElement("Value", kv.Value)));
        }
        entryEl.Add(customEl);
      }

      return new XElement("KeePassFile",
          new XElement("Root",
              new XElement("Group", entryEl)));
    }

    private static (int IconId, Dictionary<string, ModernStringValue> Strings, Dictionary<string, string> CustomData) ParseKdbx4EntryXml(XElement docRoot)
    {
      string xmlText = docRoot.ToString();
      var parsed = XDocument.Parse(xmlText);
      var entryEl = parsed.Descendants("Entry").Single();
      int iconId = int.Parse(entryEl.Element("IconID")!.Value);

      var strings = new Dictionary<string, ModernStringValue>(StringComparer.Ordinal);
      foreach (var sEl in entryEl.Elements("String"))
      {
        string key = sEl.Element("Key")!.Value;
        var valEl = sEl.Element("Value")!;
        bool prot = string.Equals((string?)valEl.Attribute("ProtectInMemory"), "True", StringComparison.OrdinalIgnoreCase);
        strings[key] = new ModernStringValue { Value = valEl.Value, IsProtected = prot };
      }

      var customData = new Dictionary<string, string>(StringComparer.Ordinal);
      var customEl = entryEl.Element("CustomData");
      if (customEl != null)
      {
        foreach (var item in customEl.Elements("Item"))
        {
          customData[item.Element("Key")!.Value] = item.Element("Value")!.Value;
        }
      }

      return (iconId, strings, customData);
    }
  }
}
