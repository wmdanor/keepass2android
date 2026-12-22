/*
 * This file is part of Keepass2Android, Copyright 2026 Keepass2Android Modern UI Contributors.
 *
 *   Keepass2Android is free software: you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation, either version 3 of the License, or
 *   (at your option) any later version.
 *
 *   Keepass2Android is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.
 */

package keepass2android.javafilestorage;

/**
 * Callback implemented by the C# app layer to resolve ephemeral SSH identities
 * strictly in memory from the currently unlocked KDBX vault.
 */
@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
public interface VaultSshIdentityProvider {
    VaultSshIdentity[] resolveIdentities(String keySelector, String host, int port, String username);
}
