// This file is part of Keepass2Android, Copyright 2026 Keepass2Android Modern UI Contributors.
//
//   Keepass2Android is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation, either version 3 of the License, or
//   (at your option) any later version.
//
//   Keepass2Android is distributed in the hope that it will be useful,
//   but WITHOUT ANY WARRANTY; without even the implied warranty of
//   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//   GNU General Public License for more details.
//
//   You should have received a copy of the GNU General Public License
//   along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.

#nullable enable

using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Kp2aSimpleLogin
{
  public sealed class SimpleLoginApiException : Exception
  {
    public int StatusCode { get; }
    public bool IsRateLimited => StatusCode == 429;
    public int? RetryAfterSeconds { get; }

    public SimpleLoginApiException(string message, int statusCode, int? retryAfterSeconds = null, Exception? inner = null)
        : base(message, inner)
    {
      StatusCode = statusCode;
      RetryAfterSeconds = retryAfterSeconds;
    }
  }

  public sealed class SimpleLoginAliasOptions
  {
    [JsonPropertyName("can_create")]
    public bool CanCreate { get; set; }

    [JsonPropertyName("prefix_suggestion")]
    public string PrefixSuggestion { get; set; } = string.Empty;

    [JsonPropertyName("suffixes")]
    public List<SimpleLoginSuffix> Suffixes { get; set; } = new List<SimpleLoginSuffix>();

    [JsonPropertyName("recommendation")]
    public SimpleLoginRecommendation? Recommendation { get; set; }
  }

  public sealed class SimpleLoginSuffix
  {
    [JsonPropertyName("suffix")]
    public string Suffix { get; set; } = string.Empty;

    [JsonPropertyName("signed_suffix")]
    public string SignedSuffix { get; set; } = string.Empty;

    [JsonPropertyName("is_custom")]
    public bool IsCustom { get; set; }

    [JsonPropertyName("is_premium")]
    public bool IsPremium { get; set; }
  }

  public sealed class SimpleLoginRecommendation
  {
    [JsonPropertyName("alias")]
    public string Alias { get; set; } = string.Empty;

    [JsonPropertyName("hostname")]
    public string Hostname { get; set; } = string.Empty;
  }

  public sealed class SimpleLoginMailbox
  {
    [JsonPropertyName("id")]
    public int Id { get; set; }

    [JsonPropertyName("email")]
    public string Email { get; set; } = string.Empty;

    [JsonPropertyName("verified")]
    public bool Verified { get; set; }

    [JsonPropertyName("default")]
    public bool IsDefault { get; set; }

    [JsonPropertyName("nb_alias")]
    public int AliasCount { get; set; }
  }

  public sealed class SimpleLoginMailboxesResponse
  {
    [JsonPropertyName("mailboxes")]
    public List<SimpleLoginMailbox> Mailboxes { get; set; } = new List<SimpleLoginMailbox>();
  }

  public sealed class SimpleLoginDomain
  {
    [JsonPropertyName("domain")]
    public string Domain { get; set; } = string.Empty;

    [JsonPropertyName("is_custom")]
    public bool IsCustom { get; set; }
  }

  public sealed class SimpleLoginAliasMailboxRef
  {
    [JsonPropertyName("id")]
    public int Id { get; set; }

    [JsonPropertyName("email")]
    public string Email { get; set; } = string.Empty;
  }

  public sealed class SimpleLoginAlias
  {
    [JsonPropertyName("id")]
    public int Id { get; set; }

    [JsonPropertyName("email")]
    public string Email { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("note")]
    public string? Note { get; set; }

    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }

    [JsonPropertyName("pinned")]
    public bool Pinned { get; set; }

    [JsonPropertyName("disable_pgp")]
    public bool DisablePgp { get; set; }

    [JsonPropertyName("creation_timestamp")]
    public long CreationTimestamp { get; set; }

    [JsonPropertyName("nb_forward")]
    public int NbForward { get; set; }

    [JsonPropertyName("nb_block")]
    public int NbBlock { get; set; }

    [JsonPropertyName("nb_reply")]
    public int NbReply { get; set; }

    [JsonPropertyName("mailboxes")]
    public List<SimpleLoginAliasMailboxRef> Mailboxes { get; set; } = new List<SimpleLoginAliasMailboxRef>();
  }

  public sealed class SimpleLoginAliasesResponse
  {
    [JsonPropertyName("aliases")]
    public List<SimpleLoginAlias> Aliases { get; set; } = new List<SimpleLoginAlias>();
  }

  public sealed class SimpleLoginToggleResponse
  {
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }
  }

  public sealed class SimpleLoginActivityContact
  {
    [JsonPropertyName("email")]
    public string Email { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("reverse_alias")]
    public string? ReverseAlias { get; set; }
  }

  public sealed class SimpleLoginActivity
  {
    [JsonPropertyName("action")]
    public string Action { get; set; } = string.Empty;

    [JsonPropertyName("from")]
    public string From { get; set; } = string.Empty;

    [JsonPropertyName("to")]
    public string To { get; set; } = string.Empty;

    [JsonPropertyName("timestamp")]
    public long Timestamp { get; set; }

    [JsonPropertyName("contact")]
    public SimpleLoginActivityContact? Contact { get; set; }
  }

  public sealed class SimpleLoginActivitiesResponse
  {
    [JsonPropertyName("activities")]
    public List<SimpleLoginActivity> Activities { get; set; } = new List<SimpleLoginActivity>();
  }

  public sealed class SimpleLoginContact
  {
    [JsonPropertyName("id")]
    public int Id { get; set; }

    [JsonPropertyName("contact")]
    public string ContactEmail { get; set; } = string.Empty;

    [JsonPropertyName("reverse_alias")]
    public string ReverseAlias { get; set; } = string.Empty;

    [JsonPropertyName("reverse_alias_address")]
    public string ReverseAliasAddress { get; set; } = string.Empty;

    [JsonPropertyName("existed")]
    public bool Existed { get; set; }

    [JsonPropertyName("block_forward")]
    public bool BlockForward { get; set; }

    [JsonPropertyName("creation_timestamp")]
    public long CreationTimestamp { get; set; }
  }

  public sealed class SimpleLoginContactsResponse
  {
    [JsonPropertyName("contacts")]
    public List<SimpleLoginContact> Contacts { get; set; } = new List<SimpleLoginContact>();
  }

  public sealed class SimpleLoginContactToggleResponse
  {
    [JsonPropertyName("block_forward")]
    public bool BlockForward { get; set; }
  }

  public sealed class SimpleLoginAccountSettings
  {
    [JsonPropertyName("alias_generator")]
    public string AliasGenerator { get; set; } = "word";

    [JsonPropertyName("random_alias_default_domain")]
    public string? RandomAliasDefaultDomain { get; set; }

    [JsonPropertyName("random_alias_suffix")]
    public string RandomAliasSuffix { get; set; } = "word";

    [JsonPropertyName("notification")]
    public bool Notification { get; set; }
  }

  public sealed class CreateCustomAliasRequest
  {
    [JsonPropertyName("alias_prefix")]
    public string AliasPrefix { get; set; } = string.Empty;

    [JsonPropertyName("signed_suffix")]
    public string SignedSuffix { get; set; } = string.Empty;

    [JsonPropertyName("mailbox_ids")]
    public List<int> MailboxIds { get; set; } = new List<int>();

    [JsonPropertyName("note")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Note { get; set; }

    [JsonPropertyName("name")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Name { get; set; }
  }

  public sealed class CreateRandomAliasRequest
  {
    [JsonPropertyName("note")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Note { get; set; }
  }

  public sealed class UpdateAliasRequest
  {
    [JsonPropertyName("note")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Note { get; set; }

    [JsonPropertyName("name")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Name { get; set; }

    [JsonPropertyName("mailbox_ids")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<int>? MailboxIds { get; set; }

    [JsonPropertyName("pinned")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? Pinned { get; set; }

    [JsonPropertyName("disable_pgp")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? DisablePgp { get; set; }
  }

  public sealed class CreateContactRequest
  {
    [JsonPropertyName("contact")]
    public string Contact { get; set; } = string.Empty;
  }

  public sealed class UpdateAccountSettingsRequest
  {
    [JsonPropertyName("alias_generator")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AliasGenerator { get; set; }

    [JsonPropertyName("random_alias_default_domain")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RandomAliasDefaultDomain { get; set; }

    [JsonPropertyName("random_alias_suffix")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RandomAliasSuffix { get; set; }
  }

  public enum SimpleLoginAliasListFilter
  {
    All = 0,
    Enabled = 1,
    Disabled = 2,
    Pinned = 3
  }
}
