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
using System.Linq;

namespace keepass2android.modern.Core
{
  public enum SaveLoginAction
  {
    CreateNew,
    AlreadySaved,
    UpdatePassword
  }

  /// <summary>An existing entry of the website or app for which a login should be saved.</summary>
  public sealed class SavedLogin
  {
    public string UserName { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;

    /// <summary>False if the vault is read-only or the password is a reference to another entry.</summary>
    public bool CanUpdatePassword { get; set; }
  }

  /// <summary>
  /// Compares a login which Android offers to save with the existing entries of the same website or app.
  /// </summary>
  public sealed class SaveLoginPlan
  {
    public SaveLoginAction Action { get; }

    /// <summary>Indexes of the entries which contain the login already, or whose password can be updated.</summary>
    public IReadOnlyList<int> Entries { get; }

    private SaveLoginPlan(SaveLoginAction action, IReadOnlyList<int> entries)
    {
      Action = action;
      Entries = entries;
    }

    /// <param name="userName">Empty if it is not known, for example because it was asked for on another screen.</param>
    /// <param name="password">Empty if only a user name was entered.</param>
    /// <param name="savedLogins">Entries of the same website or app.</param>
    public static SaveLoginPlan Create(string? userName, string? password, IReadOnlyList<SavedLogin> savedLogins)
    {
      string user = (userName ?? string.Empty).Trim();
      string pass = password ?? string.Empty;
      if (user.Length == 0 && pass.Length == 0)
        return new SaveLoginPlan(SaveLoginAction.CreateNew, Array.Empty<int>());

      var sameUser = Enumerable.Range(0, savedLogins.Count)
        .Where(i => user.Length == 0 || string.Equals(savedLogins[i].UserName.Trim(), user, StringComparison.OrdinalIgnoreCase))
        .ToList();

      var alreadySaved = sameUser.Where(i => pass.Length == 0 || savedLogins[i].Password == pass).ToList();
      if (alreadySaved.Count > 0)
        return new SaveLoginPlan(SaveLoginAction.AlreadySaved, alreadySaved);

      var updatable = sameUser.Where(i => savedLogins[i].CanUpdatePassword).ToList();
      return updatable.Count > 0
        ? new SaveLoginPlan(SaveLoginAction.UpdatePassword, updatable)
        : new SaveLoginPlan(SaveLoginAction.CreateNew, Array.Empty<int>());
    }
  }
}
