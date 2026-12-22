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
using System.Collections.Generic;
using System.Net;

namespace keepass2android.modern.Core
{
  public enum MasterKeyPartAction
  {
    /// <summary>Leave the part as it is, whether it is currently in use or not.</summary>
    Keep,
    /// <summary>Add the part, or replace the current one.</summary>
    Set,
    Remove
  }

  public enum HardwareKeyKind
  {
    None,
    /// <summary>KeePassXC compatible challenge-response: the hardware key is asked on every load and save.</summary>
    ChallengeResponse,
    /// <summary>OTP or KeeChallenge: the secret was unlocked with the hardware key when the database was opened.</summary>
    StoredSecret
  }

  public enum MasterKeyChangeProblem
  {
    None,
    NoChanges,
    PasswordsDoNotMatch,
    PasswordOrKeyFileRequired,
    HardwareKeyNotSupportedByFormat,
    /// <summary>The unlock screen cannot combine an OTP or KeeChallenge key with a key file.</summary>
    KeyFileNotSupportedWithStoredSecret
  }

  /// <summary>
  /// Describes a change of the master key part by part. Everything the user did not touch is kept, so changing
  /// the password never drops the key file or the hardware key.
  /// </summary>
  public sealed class MasterKeyChangePlan
  {
    // Must match PasswordActivity.GetKeyProviderString/SetKeyProviderFromString
    private const string KeyProviderPrefix = "_KP2A_KEYTYPES:";
    private const string KeyProviderKeyFile = "KeyFile";
    private const string KeyProviderChallengeXC = "ChallengeXC";

    public bool HasPassword { get; init; }
    public bool HasKeyFile { get; init; }
    public HardwareKeyKind HardwareKey { get; init; }
    public bool FormatSupportsHardwareKey { get; init; }

    public string NewPassword { get; set; } = string.Empty;
    public string NewPasswordConfirmation { get; set; } = string.Empty;
    public bool RemovePassword { get; set; }
    public MasterKeyPartAction KeyFileAction { get; set; }
    public MasterKeyPartAction HardwareKeyAction { get; set; }

    /// <summary>Empty password fields mean "keep the current password", never "remove it".</summary>
    public MasterKeyPartAction PasswordAction
    {
      get
      {
        if (RemovePassword)
          return MasterKeyPartAction.Remove;
        return NewPassword.Length > 0 || NewPasswordConfirmation.Length > 0
            ? MasterKeyPartAction.Set
            : MasterKeyPartAction.Keep;
      }
    }

    public bool WillHavePassword => IsPresentAfter(PasswordAction, HasPassword);

    public bool WillHaveKeyFile => IsPresentAfter(KeyFileAction, HasKeyFile);

    public HardwareKeyKind HardwareKeyAfterChange => HardwareKeyAction switch
    {
      MasterKeyPartAction.Set => HardwareKeyKind.ChallengeResponse,
      MasterKeyPartAction.Remove => HardwareKeyKind.None,
      _ => HardwareKey
    };

    /// <summary>True if more than the password's text changes, so that unlocking works differently afterwards.</summary>
    public bool ChangesRequiredParts =>
        PasswordAction == MasterKeyPartAction.Remove
        || KeyFileAction != MasterKeyPartAction.Keep
        || HardwareKeyAction != MasterKeyPartAction.Keep;

    public MasterKeyChangeProblem Validate()
    {
      if (PasswordAction == MasterKeyPartAction.Keep && !ChangesRequiredParts)
        return MasterKeyChangeProblem.NoChanges;

      if (PasswordAction == MasterKeyPartAction.Set
          && !string.Equals(NewPassword, NewPasswordConfirmation, System.StringComparison.Ordinal))
        return MasterKeyChangeProblem.PasswordsDoNotMatch;

      if (!WillHavePassword && !WillHaveKeyFile)
        return MasterKeyChangeProblem.PasswordOrKeyFileRequired;

      if (HardwareKeyAction == MasterKeyPartAction.Set && !FormatSupportsHardwareKey)
        return MasterKeyChangeProblem.HardwareKeyNotSupportedByFormat;

      if (KeyFileAction == MasterKeyPartAction.Set && HardwareKeyAfterChange == HardwareKeyKind.StoredSecret)
        return MasterKeyChangeProblem.KeyFileNotSupportedWithStoredSecret;

      return MasterKeyChangeProblem.None;
    }

    /// <summary>
    /// Selects the parts of the new master key. The order (password, key file, others) is part of the key
    /// derivation and must be the same as when the database is opened.
    /// </summary>
    /// <param name="currentPassword">Kept even if it is empty: an empty password is not the same as none.</param>
    /// <param name="currentOthers">All parts which are neither a password nor a key file.</param>
    public List<T> ComposeParts<T>(
        T? currentPassword, T? currentKeyFile, IEnumerable<T> currentOthers,
        T? newPassword, T? newKeyFile, T? newHardwareKey) where T : class
    {
      var parts = new List<T>();
      AddPart(parts, PasswordAction, currentPassword, newPassword);
      AddPart(parts, KeyFileAction, currentKeyFile, newKeyFile);

      if (HardwareKeyAction == MasterKeyPartAction.Keep)
        parts.AddRange(currentOthers);
      else
        AddPart(parts, HardwareKeyAction, null, newHardwareKey);
      return parts;
    }

    /// <summary>
    /// The value stored with the recent file, from which the unlock screen preselects what to ask for.
    /// Null if only a password is needed.
    /// </summary>
    public static string? BuildKeyProviderString(string? serializedKeyFile, bool challengeResponse)
    {
      bool hasKeyFile = !string.IsNullOrEmpty(serializedKeyFile);
      if (!hasKeyFile && !challengeResponse)
        return null;

      string result = KeyProviderPrefix;
      if (challengeResponse)
        result += KeyProviderChallengeXC;
      if (hasKeyFile)
        result += KeyProviderKeyFile + WebUtility.UrlEncode(serializedKeyFile) + ";";
      return result;
    }

    private static bool IsPresentAfter(MasterKeyPartAction action, bool presentBefore)
    {
      return action == MasterKeyPartAction.Set || (action == MasterKeyPartAction.Keep && presentBefore);
    }

    private static void AddPart<T>(List<T> parts, MasterKeyPartAction action, T? current, T? replacement) where T : class
    {
      if (action == MasterKeyPartAction.Remove)
        return;

      T? part = action == MasterKeyPartAction.Set ? replacement : current;
      if (part != null)
        parts.Add(part);
      else if (action == MasterKeyPartAction.Set)
        throw new System.ArgumentNullException(nameof(replacement));
    }
  }
}
