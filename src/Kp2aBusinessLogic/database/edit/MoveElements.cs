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
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Android.App;
using Android.Content;
using KeePassLib;
using KeePassLib.Interfaces;

namespace keepass2android.database.edit
{
  public class MoveElements : OperationWithFinishHandler
  {
    private readonly List<IStructureItem> _elementsToMove;
    private readonly PwGroup _targetGroup;
    private readonly IKp2aApp _app;

    public MoveElements(List<IStructureItem> elementsToMove, PwGroup targetGroup, IKp2aApp app, OnOperationFinishedHandler operationFinishedHandler) : base(app, operationFinishedHandler)
    {
      _elementsToMove = elementsToMove;
      _targetGroup = targetGroup;
      _app = app;
    }

    private List<Database> ResolveInvolvedDatabases(IKp2aApp app, out string error)
    {
      error = null;
      var dbs = new List<Database>();
      Database addDatabase = _targetGroup != null ? app.TryFindDatabaseForElement(_targetGroup) : null;
      if (addDatabase == null
          || !addDatabase.GroupsById.TryGetValue(_targetGroup.Uuid, out PwGroup liveTarget)
          || !ReferenceEquals(liveTarget, _targetGroup))
      {
        error = "Did not find target database. Did you lock it?";
        return null;
      }
      dbs.Add(addDatabase);

      foreach (var elementToMove in _elementsToMove)
      {
        PwGroup pgParent = elementToMove.ParentGroup;
        if (pgParent != _targetGroup && pgParent != null)
        {
          var dbRem = app.TryFindDatabaseForElement(elementToMove);
          bool isCurrent = dbRem != null && (
              (elementToMove is PwEntry e && dbRem.EntriesById.TryGetValue(e.Uuid, out PwEntry liveEntry) && ReferenceEquals(liveEntry, e))
              || (elementToMove is PwGroup g && dbRem.GroupsById.TryGetValue(g.Uuid, out PwGroup liveGroup) && ReferenceEquals(liveGroup, g)));
          if (!isCurrent)
          {
            error = "Did not find source database. Did you lock it?";
            return null;
          }
          if (!dbs.Contains(dbRem))
            dbs.Add(dbRem);
        }
      }
      return dbs;
    }

    public override IEnumerable<KeePassLib.Serialization.IOConnectionInfo> TargetDatabaseIocs
    {
      get
      {
        var dbs = ResolveInvolvedDatabases(_app, out _);
        return dbs != null
            ? dbs.Where(d => d?.Ioc != null).Select(d => d.Ioc).ToList()
            : Array.Empty<KeePassLib.Serialization.IOConnectionInfo>();
      }
    }

    public override bool RunsSaveInBackground
    {
      get
      {
        var dbs = ResolveInvolvedDatabases(_app, out _);
        return dbs != null && dbs.All(d => d.CanSaveInBackground);
      }
    }

    public override void RunInBackgroundSave(IKp2aApp app)
    {
      if (!TryApplyMoveInMemory(out List<Database> allDatabasesToSave, out string error))
      {
        Finish(false, error);
        return;
      }

      bool showIoc = allDatabasesToSave.Count > 1;
      foreach (Database db in allDatabasesToSave)
      {
        app.ScheduleBackgroundSave(db, showIoc);
      }

      Finish(true);
    }

    public override void Run()
    {
      if (!TryApplyMoveInMemory(out List<Database> allDatabasesToSave, out string error))
      {
        Finish(false, error);
        return;
      }

      int indexToSave = 0;
      bool allSavesSuccess = true;
      void ContinueSave(bool success, string message, Context activeActivity)
      {
        allSavesSuccess &= success;
        indexToSave++;
        if (indexToSave == allDatabasesToSave.Count)
        {
          operationFinishedHandler.SetResult(allSavesSuccess);
          operationFinishedHandler.Run();
          return;
        }
        SaveDb saveDb = new SaveDb(_app, allDatabasesToSave[indexToSave], new ActionOnOperationFinished(_app, ContinueSave), false, null);
        saveDb.SyncInBackground = _app.SyncInBackgroundPreference;
        saveDb.SetStatusLogger(StatusLogger);
        saveDb.ShowDatabaseIocInStatus = allDatabasesToSave.Count > 1;
        saveDb.Run();
      }


      SaveDb save = new SaveDb(_app, allDatabasesToSave[0], new ActionOnOperationFinished(_app, ContinueSave), false, null);
      save.SyncInBackground = _app.SyncInBackgroundPreference;
      save.SetStatusLogger(StatusLogger);
      save.ShowDatabaseIocInStatus = allDatabasesToSave.Count > 1;
      save.Run();
    }

    private bool TryApplyMoveInMemory(out List<Database> allDatabasesToSave, out string error)
    {
      allDatabasesToSave = null;
      error = null;

      //check if we will run into problems. Then finish with error before we start doing anything.
      foreach (var _elementToMove in _elementsToMove)
      {
        PwGroup pgParent = _elementToMove.ParentGroup;
        if (pgParent != _targetGroup)
        {
          if (pgParent != null)
          {
            PwGroup group = _elementToMove as PwGroup;
            if (group != null)
            {
              if ((_targetGroup == group) || (_targetGroup.IsContainedIn(group)))
              {
                error = _app.GetResourceString(UiStringKey.CannotMoveGroupHere);
                return false;
              }
            }
          }
        }
      }

      HashSet<Database> removeDatabases = new HashSet<Database>();
      List<Database> involved = ResolveInvolvedDatabases(_app, out error);
      if (involved == null)
        return false;

      Database addDatabase = involved[0];
      if (!addDatabase.CanWrite)
      {
        error = "Cannot save changes. File is read-only!";
        return false;
      }

      // Pre-validate source databases before mutating any structure.
      foreach (var dbRem in involved)
      {
        if (!dbRem.CanWrite)
        {
          error = "Cannot save changes. File is read-only!";
          return false;
        }
      }

      foreach (var elementToMove in _elementsToMove)
      {
        if (elementToMove.ParentGroup != null)
          _app.DirtyGroups.Add(elementToMove.ParentGroup);

        PwGroup pgParent = elementToMove.ParentGroup;
        if (pgParent != _targetGroup)
        {
          if (pgParent != null) // Remove from parent
          {
            PwEntry entry = elementToMove as PwEntry;
            if (entry != null)
            {
              var dbRem = _app.FindDatabaseForElement(entry);
              removeDatabases.Add(dbRem);
              dbRem.EntriesById.Remove(entry.Uuid);
              dbRem.Elements.Remove(entry);
              pgParent.Entries.Remove(entry);
              _targetGroup.AddEntry(entry, true, true);
              addDatabase.EntriesById.Add(entry.Uuid, entry);
              addDatabase.Elements.Add(entry);
            }
            else
            {
              PwGroup group = (PwGroup)elementToMove;
              var dbRem = _app.FindDatabaseForElement(@group);
              dbRem.GroupsById.Remove(group.Uuid);
              dbRem.Elements.Remove(group);
              removeDatabases.Add(dbRem);
              pgParent.Groups.Remove(group);
              _targetGroup.AddGroup(group, true, true);
              addDatabase.GroupsById.Add(group.Uuid, group);
              addDatabase.Elements.Add(group);
            }
          }
        }
      }

      _app.DirtyGroups.Add(_targetGroup);

      //first save the database where we added the elements
      allDatabasesToSave = new List<Database> { addDatabase };
      //then all databases where we removed elements:
      removeDatabases.RemoveWhere(db => db == addDatabase);
      allDatabasesToSave.AddRange(removeDatabases);
      return true;
    }
  }
}
