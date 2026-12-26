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
using Android.App;
using Android.Content;
using KeePassLib;
using KeePassLib.Keys;

namespace keepass2android
{
  /// <summary>
  /// Replaces the master key and saves the database. The previous key is restored if saving fails.
  /// </summary>
  public class SetPassword : OperationWithFinishHandler
  {

    private readonly CompositeKey _newKey;
    private readonly IKp2aApp _app;
    private readonly Database _db;

    /// <param name="newKey">The complete new key, including the parts which are kept (key file, hardware key).</param>
    public SetPassword(IKp2aApp app, Database db, CompositeKey newKey, OnOperationFinishedHandler operationFinishedHandler) : base(app, operationFinishedHandler)
    {
      _app = app;
      _db = db;
      _newKey = newKey;
    }


    public override System.Collections.Generic.IEnumerable<KeePassLib.Serialization.IOConnectionInfo> TargetDatabaseIocs =>
        _db?.Ioc != null ? [_db.Ioc] : System.Array.Empty<KeePassLib.Serialization.IOConnectionInfo>();

    public override void Run()
    {
      StatusLogger.UpdateMessage(UiStringKey.SettingPassword);
      PwDatabase pm = _db.KpDatabase;

      DateTime previousMasterKeyChanged = pm.MasterKeyChanged;
      CompositeKey previousKey = pm.MasterKey;

      pm.MasterKeyChanged = MasterKeyUtil.GetTimeOfChange(DateTime.UtcNow, previousMasterKeyChanged);
      pm.MasterKey = _newKey;
      //another device may still upload a version with the previous key
      _db.OtherVersion.RememberMasterKey(previousKey);

      // Save Database
      _operationFinishedHandler = new AfterSave(_app, _db, previousKey, previousMasterKeyChanged, pm, operationFinishedHandler);
      SaveDb save = new SaveDb(_app, _db, operationFinishedHandler, false, null);
      save.SetStatusLogger(StatusLogger);
      save.Run();
    }

    private class AfterSave : OnOperationFinishedHandler
    {
      private readonly IKp2aApp _app;
      private readonly Database _database;
      private readonly CompositeKey _backup;
      private readonly DateTime _previousKeyChanged;
      private readonly PwDatabase _db;

      public AfterSave(IKp2aApp app, Database database, CompositeKey backup, DateTime previousKeyChanged, PwDatabase db, OnOperationFinishedHandler operationFinishedHandler) : base(app, operationFinishedHandler)
      {
        _app = app;
        _database = database;
        _previousKeyChanged = previousKeyChanged;
        _backup = backup;
        _db = db;
      }

      public override void Run()
      {
        if (Success)
        {
          _app.MarkExternalSaveSucceeded(_database);
        }
        else
        {
          _db.MasterKey = _backup;
          _db.MasterKeyChanged = _previousKeyChanged;
        }

        base.Run();
      }

    }


  }

}

