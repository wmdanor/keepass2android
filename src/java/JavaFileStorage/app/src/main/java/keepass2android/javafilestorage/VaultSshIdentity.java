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

import java.util.Arrays;

/**
 * Ephemeral in-memory SSH identity supplied by an unlocked KDBX database.
 * Never persisted to disk; callers MUST invoke {@link #wipe()} immediately after handshake.
 */
@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
public final class VaultSshIdentity {
    public String name;
    public byte[] privateKey;
    public byte[] publicKey;
    public byte[] passphrase;

    public VaultSshIdentity(String name, byte[] privateKey, byte[] publicKey, byte[] passphrase) {
        this.name = name;
        this.privateKey = privateKey;
        this.publicKey = publicKey;
        this.passphrase = passphrase;
    }

    public void wipe() {
        if (privateKey != null) {
            Arrays.fill(privateKey, (byte) 0);
            privateKey = null;
        }
        if (publicKey != null) {
            Arrays.fill(publicKey, (byte) 0);
            publicKey = null;
        }
        if (passphrase != null) {
            Arrays.fill(passphrase, (byte) 0);
            passphrase = null;
        }
    }
}
