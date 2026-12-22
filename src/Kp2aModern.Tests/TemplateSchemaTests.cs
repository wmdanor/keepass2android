using System;
using System.Collections.Generic;
using System.Linq;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class TemplateSchemaTests
  {
    [Fact]
    public void BuiltInTemplates_MatchKeePassXcModernDefinitions()
    {
      var templates = ModernTemplateSchema.BuiltInTemplates();
      Assert.Equal(6, templates.Count);

      Assert.Contains(templates, t => t.Id == ModernTemplateSchema.BuiltInCreditCardId && t.Name == "Credit Card" && t.IconNumber == 66);
      Assert.Contains(templates, t => t.Id == ModernTemplateSchema.BuiltInBankAccountId && t.Name == "Bank Account" && t.IconNumber == 37);
      Assert.Contains(templates, t => t.Id == ModernTemplateSchema.BuiltInSecureNoteId && t.Name == "Secure Note" && t.IconNumber == 44);
      Assert.Contains(templates, t => t.Id == ModernTemplateSchema.BuiltInWifiId && t.Name == "Wi-Fi Network" && t.IconNumber == 1);
      Assert.Contains(templates, t => t.Id == ModernTemplateSchema.BuiltInIdentityId && t.Name == "Identity" && t.IconNumber == 9);
      Assert.Contains(templates, t => t.Id == ModernTemplateSchema.BuiltInSshKeyId && t.Name == "SSH Key" && t.IconNumber == 30);

      var card = templates.Single(t => t.Id == ModernTemplateSchema.BuiltInCreditCardId);
      Assert.Equal(new[] { "Cardholder", "Card Number", "Expiration Date", "CVV", "PIN", "Issuer" },
          card.Fields.Select(f => f.Key).ToArray());
      Assert.True(card.Fields.Single(f => f.Key == "CVV").IsProtected);
      Assert.False(card.Fields.Single(f => f.Key == "Card Number").IsProtected);

      var ssh = templates.Single(t => t.Id == ModernTemplateSchema.BuiltInSshKeyId);
      Assert.Equal(new[] { "Key Type", "Fingerprint", "Public Key", "Password" },
          ssh.Fields.Select(f => f.Key).ToArray());
      Assert.Equal("Passphrase", ssh.Fields.Single(f => f.Key == "Password").Label);
      Assert.Equal(ModernFieldType.Multiline, ssh.Fields.Single(f => f.Key == "Public Key").FieldType);
      Assert.True(ssh.Fields.Single(f => f.Key == "Password").IsProtected);
      Assert.False(ssh.Fields.Single(f => f.Key == "Public Key").IsProtected);
    }

    [Fact]
    public void ParseTemplateUuidLink_Accepts32CharHexAndHyphenatedBigEndianUuid()
    {
      const string hex = "49DD48DBFF149445B3392CE90EA75309";
      const string braced = "{49dd48db-ff14-9445-b339-2ce90ea75309}";

      Assert.True(ModernTemplateSchema.TryParseTemplateUuidBytes(hex, out var hexBytes));
      Assert.True(ModernTemplateSchema.TryParseTemplateUuidBytes(braced, out var guidBytes));
      Assert.Equal(hexBytes, guidBytes);
      Assert.Equal(hex, ModernTemplateSchema.ToUppercaseHexUuid(guidBytes));

      Assert.False(ModernTemplateSchema.TryParseTemplateUuidBytes("", out _));
      Assert.False(ModernTemplateSchema.TryParseTemplateUuidBytes("not-a-uuid", out _));
    }

    [Fact]
    public void ParseTemplateSchema_OrdersByEtmPosition_AndRespectsDividerAndTypes()
    {
      var attrs = new Dictionary<string, ModernStringValue>
      {
        ["_etm_template"] = new() { Value = "1" },
        ["_etm_position_Issuer"] = new() { Value = "2" },
        ["_etm_title_Issuer"] = new() { Value = "Card Issuer" },
        ["_etm_type_Issuer"] = new() { Value = "Inline" },

        ["_etm_position_Divider1"] = new() { Value = "1" },
        ["_etm_title_Divider1"] = new() { Value = "Security" },
        ["_etm_type_Divider1"] = new() { Value = "Divider" },

        ["_etm_position_SecretNote"] = new() { Value = "0" },
        ["_etm_title_SecretNote"] = new() { Value = "Secret Note" },
        ["_etm_type_SecretNote"] = new() { Value = "Protected Multiline" },

        ["_etm_position_ConfirmPwd"] = new() { Value = "3" },
        ["_etm_title_ConfirmPwd"] = new() { Value = "Confirm" },
        ["_etm_type_ConfirmPwd"] = new() { Value = "@confirm" }
      };

      var fields = ModernTemplateSchema.ParseTemplateSchema(attrs);
      Assert.Equal(3, fields.Count); // @confirm ignored
      Assert.Equal("SecretNote", fields[0].Key);
      Assert.Equal(ModernFieldType.ProtectedMultiline, fields[0].FieldType);
      Assert.True(fields[0].IsProtected);

      Assert.Equal("Divider1", fields[1].Key);
      Assert.Equal(ModernFieldType.Divider, fields[1].FieldType);
      Assert.Equal("Security", fields[1].Label);

      Assert.Equal("Issuer", fields[2].Key);
      Assert.Equal("Card Issuer", fields[2].Label);
      Assert.Equal(ModernFieldType.Inline, fields[2].FieldType);
    }

    [Fact]
    public void ParseTemplateSchema_HandlesLegacyKp2aSpecialFieldsAndPlainTemplates()
    {
      var legacyAttrs = new Dictionary<string, ModernStringValue>
      {
        ["_etm_template"] = new() { Value = "1" },
        ["_etm_position_Number"] = new() { Value = "0" },
        ["_etm_title_Number"] = new() { Value = "Number" },
        ["_etm_type_Number"] = new() { Value = "Inline" },
        ["_etm_position_@exp_date"] = new() { Value = "1" },
        ["_etm_title_@exp_date"] = new() { Value = "@exp_date" },
        ["_etm_type_@exp_date"] = new() { Value = "Date Time" },
      };

      var parsed = ModernTemplateSchema.ParseTemplateSchema(legacyAttrs);
      Assert.Equal(2, parsed.Count);
      Assert.Equal("Number", parsed[0].Key);
      Assert.Equal("@exp_date", parsed[1].Key);
      Assert.Equal("Expiry Date", parsed[1].Label);
      Assert.Equal(ModernFieldType.Date, parsed[1].FieldType);

      // Plain KeePass template without _etm_position_*
      var plainAttrs = new Dictionary<string, ModernStringValue>
      {
        ["UserName"] = new() { Value = "user@example.com" },
        ["CustomToken"] = new() { Value = "abc", IsProtected = true }
      };
      var plain = ModernTemplateSchema.ParseTemplateSchema(plainAttrs);
      Assert.Equal(2, plain.Count);
      Assert.Equal("UserName", plain[0].Key);
      Assert.Equal("CustomToken", plain[1].Key);
      Assert.True(plain[1].IsProtected);
    }

    [Fact]
    public void BuildTemplateEditFromEntry_StripsLiveSecretsAndNotes()
    {
      var attrs = new Dictionary<string, ModernStringValue>
      {
        ["Title"] = new() { Value = "Corporate Visa" },
        ["UserName"] = new() { Value = "alice" },
        ["Password"] = new() { Value = "SuperSecret123!", IsProtected = true },
        ["Notes"] = new() { Value = "Private account notes" },
        ["Card Number"] = new() { Value = "4111-2222-3333-4444", IsProtected = false },
        ["PIN"] = new() { Value = "9999", IsProtected = true },
        ["otp"] = new() { Value = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", IsProtected = true }
      };

      var edit = ModernTemplateSchema.BuildTemplateEditFromEntry(
          "Corporate Visa",
          66,
          null,
          attrs,
          existingTemplateSchema: null,
          customFieldOrderJson: "[\"PIN\",\"Card Number\"]");

      Assert.Equal("Corporate Visa", edit.Name);
      Assert.Equal(string.Empty, edit.Notes);
      Assert.All(edit.Fields, f => Assert.Equal(string.Empty, f.DefaultValue));
      Assert.DoesNotContain(edit.Fields, f => f.Key == "otp");
      // Custom fields follow KeePassXC.CustomFieldOrder ("PIN" before "Card Number")
      int pinIdx = edit.Fields.FindIndex(f => f.Key == "PIN");
      int numIdx = edit.Fields.FindIndex(f => f.Key == "Card Number");
      Assert.True(pinIdx >= 0 && numIdx > pinIdx);
    }

    [Fact]
    public void ResolveEntryFields_OrdersTemplateFieldsThenStandardThenCustomOrder()
    {
      var schema = ModernTemplateSchema.BuiltInTemplates()
          .Single(t => t.Id == ModernTemplateSchema.BuiltInCreditCardId).Fields;

      var entryAttrs = new Dictionary<string, ModernStringValue>
      {
        ["Title"] = new() { Value = "Sapphire" },
        ["Cardholder"] = new() { Value = "Ada Lovelace" },
        ["Card Number"] = new() { Value = "4242" },
        ["PIN"] = new() { Value = "1234", IsProtected = true },
        ["Branch"] = new() { Value = "London" },
        ["AccountTier"] = new() { Value = "Reserve" },
        ["_etm_template_uuid"] = new() { Value = "ABC" }
      };

      var resolved = ModernTemplateSchema.ResolveEntryFields(
          entryAttrs,
          schema,
          customFieldOrderJson: "[\"AccountTier\",\"Branch\"]");

      Assert.Equal("Title", resolved[0].Key);
      Assert.Equal("Cardholder", resolved[1].Key);
      Assert.Equal("CVV", resolved[4].Key);
      Assert.False(resolved[4].HasValue);
      Assert.False(resolved[4].ExistsOnEntry);

      int tierIdx = resolved.FindIndex(f => f.Key == "AccountTier");
      int branchIdx = resolved.FindIndex(f => f.Key == "Branch");
      Assert.True(tierIdx >= 0 && branchIdx == tierIdx + 1);
      Assert.DoesNotContain(resolved, f => f.Key == "_etm_template_uuid");
    }

    [Fact]
    public void TryValidateTemplateEdit_RejectsReservedOrDuplicateKeys_AndDeduplicatesDividers()
    {
      var edit = new ModernTemplateDefinitionEdit
      {
        Name = "My Template",
        Fields = new List<ModernTemplateField>
        {
          new() { Key = "", Label = "Group A", FieldType = ModernFieldType.Divider, IsCustom = true },
          new() { Key = "", Label = "Group B", FieldType = ModernFieldType.Divider, IsCustom = true },
          new() { Key = "API Key", Label = "API Key", FieldType = ModernFieldType.ProtectedInline, IsCustom = true }
        }
      };

      Assert.True(ModernTemplateSchema.TryValidateTemplateEdit(edit, out var normalized, out var err));
      Assert.Null(err);
      Assert.Equal("Divider1", normalized[0].Key);
      Assert.Equal("Divider2", normalized[1].Key);
      Assert.Equal("API Key", normalized[2].Key);

      edit.Fields.Add(new ModernTemplateField { Key = "Title", Label = "Title", IsCustom = false });
      Assert.False(ModernTemplateSchema.TryValidateTemplateEdit(edit, out _, out err));
      Assert.Contains("Title", err!);
    }

    [Fact]
    public void MergeTemplates_SuppressesBuiltInsWithMatchingDbNames()
    {
      var dbTemplates = new List<ModernTemplateInfo>
      {
        new() { Id = "AAA", Name = "credit card", IsBuiltIn = false },
        new() { Id = "BBB", Name = "Custom Server", IsBuiltIn = false }
      };

      var merged = ModernTemplateSchema.MergeTemplates(dbTemplates);
      Assert.Equal(7, merged.Count); // 2 DB + 5 remaining built-ins
      Assert.Single(merged, t => string.Equals(t.Name, "Credit Card", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void InternalKeys_AreHiddenAndFormattedCleanly()
    {
      Assert.False(ModernTemplateSchema.IsFieldVisibleKey(ModernTemplateSchema.Kp2aTemplateIdKey));
      Assert.False(ModernTemplateSchema.IsCustomFieldKey(ModernTemplateSchema.Kp2aTemplateIdKey));

      var attrs = new Dictionary<string, ModernStringValue>
      {
        ["Title"] = new() { Value = "Legacy Entry" },
        [ModernTemplateSchema.Kp2aTemplateIdKey] = new() { Value = "10F8C25C26AE9B49A47FDA7CDACACEE2" },
        ["Account Note"] = new() { Value = "Primary" }
      };
      var resolved = ModernTemplateSchema.ResolveEntryFields(attrs, null, null);
      Assert.DoesNotContain(resolved, f => f.Key == ModernTemplateSchema.Kp2aTemplateIdKey);
      Assert.Contains(resolved, f => f.Key == "Account Note");

      var invalidEdit = new ModernTemplateDefinitionEdit
      {
        Name = "Invalid",
        Fields = new List<ModernTemplateField>
        {
          new() { Key = ModernTemplateSchema.Kp2aTemplateIdKey, Label = ModernTemplateSchema.Kp2aTemplateIdKey, IsCustom = true }
        }
      };
      Assert.False(ModernTemplateSchema.TryValidateTemplateEdit(invalidEdit, out _, out var err));
      Assert.Contains(ModernTemplateSchema.Kp2aTemplateIdKey, err!);

      Assert.Equal("URL 1", ModernTemplateSchema.FormatAdditionalUrlLabel("KP2A_URL_1"));
      Assert.Equal("URL 12", ModernTemplateSchema.FormatAdditionalUrlLabel("KP2A_URL_12"));
      Assert.Equal("Work", ModernTemplateSchema.FormatAdditionalUrlLabel("KP2A_URL_Work"));
      Assert.Equal("URL", ModernTemplateSchema.FormatAdditionalUrlLabel("KP2A_URL_"));
      Assert.Equal("URL", ModernTemplateSchema.FormatAdditionalUrlLabel(""));
    }

    [Fact]
    public void ParseTemplateSchema_PlainFallback_IgnoresLegacyAtResourceTitleTokens()
    {
      var attrs = new Dictionary<string, ModernStringValue>
      {
        ["UserName"] = new() { Value = "alice" },
        ["_etm_title_UserName"] = new() { Value = "@entry_user_name" },
        ["PinCode"] = new() { Value = "1234", IsProtected = true },
        ["_etm_title_PinCode"] = new() { Value = "@pin_code_label" }
      };

      var fields = ModernTemplateSchema.ParseTemplateSchema(attrs);
      var userField = Assert.Single(fields, f => f.Key == "UserName");
      var pinField = Assert.Single(fields, f => f.Key == "PinCode");

      Assert.Equal("Username", userField.Label);
      Assert.Equal("PinCode", pinField.Label);
    }
  }
}
