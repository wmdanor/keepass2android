// This file is part of Keepass2Android, Copyright 2025 Philipp Crocoll.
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

using System;
using System.Collections.Generic;
using System.Globalization;
using Android.Content;
using keepass2android.modern.Core;
using PluginTOTP;

namespace keepass2android
{
  internal class KeeWebOtpPluginAdapter : ITotpPluginAdapter
  {
    public TotpData GetTotpData(IDictionary<string, string> entryFields, Context ctx, bool muteWarnings)
    {
      TotpData res = new TotpData();
      string data;
      if (!entryFields.TryGetValue("otp", out data))
      {
        return res;
      }
      res.InternalFields.Add("otp");

      // The editor uses the same parser, so that both agree on the settings
      if (!data.TrimStart().StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)
          || !OtpUriHelper.TryParseInput(data, out ParsedOtpConfig config, out _))
        return res;

      res.TotpSeed = config.Secret;
      res.Length = config.Digits.ToString(CultureInfo.InvariantCulture);
      res.Duration = config.Period.ToString(CultureInfo.InvariantCulture);
      res.Encoder = config.IsSteam ? TotpData.EncoderSteam : TotpData.EncoderRfc6238;
      res.HashAlgorithm = config.Algorithm switch
      {
        OtpAlgorithm.Sha256 => TotpData.HashSha256,
        OtpAlgorithm.Sha512 => TotpData.HashSha512,
        _ => TotpData.HashSha1
      };

      res.IsTotpEntry = true;
      return res;
    }
  }
}