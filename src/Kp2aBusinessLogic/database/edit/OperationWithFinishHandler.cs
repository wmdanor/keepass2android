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
using Android.App;
using Android.Content;
using KeePassLib.Interfaces;
using KeePassLib.Serialization;

namespace keepass2android
{

  public abstract class OperationWithFinishHandler
  {

    protected OnOperationFinishedHandler _operationFinishedHandler;
    public IKp2aStatusLogger StatusLogger = new Kp2aNullStatusLogger(); //default: empty but not null
    private IActiveContextProvider _activeContextProvider;

    protected OperationWithFinishHandler(IActiveContextProvider activeContextProvider, OnOperationFinishedHandler operationFinishedHandler)
    {
      _activeContextProvider = activeContextProvider;
      _operationFinishedHandler = operationFinishedHandler;
    }

    public OnOperationFinishedHandler operationFinishedHandler
    {
      get { return _operationFinishedHandler; }
      set { _operationFinishedHandler = value; }
    }


    protected virtual void Finish(bool result, String message, bool importantMessage = false, Exception exception = null)
    {
      if (operationFinishedHandler != null)
      {
        operationFinishedHandler.SetResult(result, message, importantMessage, exception);
        operationFinishedHandler.Run();
      }
    }

    protected void Finish(bool result)
    {
      if (operationFinishedHandler != null)
      {
        operationFinishedHandler.SetResult(result);
        operationFinishedHandler.Run();
      }
    }

    public void SetStatusLogger(IKp2aStatusLogger statusLogger)
    {
      if (operationFinishedHandler != null)
      {
        operationFinishedHandler.StatusLogger = statusLogger;
      }
      StatusLogger = statusLogger;
    }

    /// <summary>
    /// When true, <see cref="BlockingOperationStarter"/> applies this operation's in-memory database
    /// edit immediately on the calling thread, schedules encryption/saving on the non-cancellable
    /// background save coordinator, and completes without showing a modal progress dialog.
    /// </summary>
    public virtual bool RunsSaveInBackground => false;

    /// <summary>
    /// Executes the immediate in-memory phase of a non-blocking save operation and enqueues the
    /// background write via <see cref="IKp2aApp.ScheduleBackgroundSave"/>.
    /// </summary>
    public virtual void RunInBackgroundSave(IKp2aApp app)
    {
      Run();
    }

    /// <summary>
    /// Database IOCs touched by this operation. Blocking runs wait for pending background saves
    /// only on these databases so an unanswered conflict prompt on another database never stalls them.
    /// </summary>
    public virtual IEnumerable<IOConnectionInfo> TargetDatabaseIocs => Array.Empty<IOConnectionInfo>();

    public abstract void Run();
  }
}

