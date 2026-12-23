/*
This file is part of Keepass2Android, Copyright 2013 Philipp Crocoll. This file is based on Keepassdroid, Copyright Brian Pellin.

  Keepass2Android is free software: you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation, either version 2 of the License, or
  (at your option) any later version.

  Keepass2Android is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.
  */
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using KeePass.Util.Spr;
using KeePassLib;
using KeePassLib.Collections;
using KeePassLib.Interfaces;
using KeePassLib.Utility;

namespace keepass2android
{
  /// <summary>
  /// Helper class providing methods to search a given database for specific things
  /// </summary>
  public class SearchDbHelper
  {
    private readonly IKp2aApp _app;


    public SearchDbHelper(IKp2aApp app)
    {
      _app = app;
    }


    public PwGroup SearchForText(Database database, string str)
    {
      SearchParameters sp = new SearchParameters { SearchString = str };

      return Search(database, sp, null);
    }
    public PwGroup Search(Database database, SearchParameters sp, IDictionary<PwUuid, KeyValuePair<string, string>> resultContexts)
    {

      if (sp.RegularExpression) // Validate regular expression
      {
        new Regex(sp.SearchString);
      }

      string strGroupName = _app.GetResourceString(UiStringKey.search_results) + " (\"" + sp.SearchString + "\")";
      PwGroup pgResults = new PwGroup(true, true, strGroupName, PwIcon.EMailSearch) { IsVirtual = true };

      PwObjectList<PwEntry> listResults = pgResults.Entries;


      database.Root.SearchEntries(sp, listResults, resultContexts, new NullStatusLogger());


      return pgResults;


    }


    public PwGroup SearchForUuid(Database database, string uuid)
    {
      SearchParameters sp = SearchParameters.None;
      sp.SearchInUuids = true;
      sp.SearchString = uuid;

      if (sp.RegularExpression) // Validate regular expression
      {
        new Regex(sp.SearchString);
      }

      string strGroupName = _app.GetResourceString(UiStringKey.search_results);
      PwGroup pgResults = new PwGroup(true, true, strGroupName, PwIcon.EMailSearch) { IsVirtual = true };

      PwObjectList<PwEntry> listResults = pgResults.Entries;

      database.Root.SearchEntries(sp, listResults, new NullStatusLogger());

      return pgResults;

    }

    /// <summary>
    /// Returns all entries whose <c>KPEX_PASSKEY_RELYING_PARTY</c> extra field exactly matches
    /// <paramref name="relyingParty"/> (case-insensitive).
    /// </summary>
    public PwGroup SearchForRelyingParty(Database database, string relyingParty)
    {
      string strGroupName = _app.GetResourceString(UiStringKey.search_results);
      PwGroup pgResults = new PwGroup(true, true, strGroupName, PwIcon.EMailSearch) { IsVirtual = true };

      // An empty relying party must never match: otherwise every entry without a passkey
      // (ReadSafe returns "" for missing fields) would be returned.
      if (string.IsNullOrWhiteSpace(relyingParty))
        return pgResults;

      foreach (PwEntry entry in database.EntriesById.Values)
      {
        if (!entry.GetSearchingEnabled())
          continue;
        var storedRp = entry.Strings.ReadSafe(Kp2aPasskey.Core.PasskeyStorage.FieldRelyingParty);
        if (string.IsNullOrWhiteSpace(storedRp))
          continue;
        if (string.Equals(storedRp, relyingParty, StringComparison.OrdinalIgnoreCase))
          pgResults.AddEntry(entry, false);
      }

      return pgResults;
    }

    private static readonly Lazy<PublicSuffixList> PublicSuffixes = new Lazy<PublicSuffixList>(() =>
    {
      using var reader = new System.IO.StreamReader(Android.App.Application.Context.Assets!.Open("publicsuffix.txt"));
      return new PublicSuffixList(reader);
    });

    /// <summary>
    /// Returns the entries which are linked to the given website or app ("androidapp://package"), closest matches first.
    /// </summary>
    public PwGroup SearchForUrl(Database database, string url)
    {
      string strGroupName = _app.GetResourceString(UiStringKey.search_results) + " (\"" + url + "\")";
      PwGroup pgResults = new PwGroup(true, true, strGroupName, PwIcon.EMailSearch) { IsVirtual = true };

      var matches = new List<KeyValuePair<int, PwEntry>>();
      foreach (PwEntry entry in database.EntriesById.Values)
      {
        if (!entry.GetSearchingEnabled())
          continue;

        int score = EntryLinkMatcher.GetMatchScore(url, GetLinkFields(database, entry), PublicSuffixes.Value);
        if (score > 0)
          matches.Add(new KeyValuePair<int, PwEntry>(score, entry));
      }

      foreach (var match in matches.OrderByDescending(m => m.Key))
        pgResults.AddEntry(match.Value, false);

      return pgResults;
    }

    /// <summary>
    /// Returns the entries which may already contain a login for the given website or app. This includes other subdomains
    /// of the website, so the result must not be used to suggest logins.
    /// </summary>
    public List<PwEntry> FindEntriesOfSameSite(Database database, string url)
    {
      return database.EntriesById.Values
        .Where(entry => entry.GetSearchingEnabled()
                        && EntryLinkMatcher.IsSameSiteOrApp(url, GetLinkFields(database, entry), PublicSuffixes.Value))
        .ToList();
    }

    private static IEnumerable<KeyValuePair<string, string>> GetLinkFields(Database database, PwEntry entry)
    {
      foreach (var field in entry.Strings)
      {
        if (!EntryLinkMatcher.IsLinkField(field.Key))
          continue;

        string value = SprEngine.Compile(field.Value.ReadString(),
          new SprContext(entry, database.KpDatabase, SprCompileFlags.References));
        yield return new KeyValuePair<string, string>(field.Key, value);
      }
    }

  }
}
