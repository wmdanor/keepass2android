/*
 * This file is part of Keepass2Android, Copyright 2025 Philipp Crocoll.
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

import com.jcraft.jsch.ChannelSftp;
import com.jcraft.jsch.SftpATTRS;
import com.jcraft.jsch.SftpException;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Replaces a file on an SFTP server. The server always keeps a complete file under its normal name:
 * the new content is written next to it first and then renamed over it.
 */
final class SftpReplace {
	/** Expected hash which stands for "there is no file on the server". */
	static final String NO_FILE = "";

	private static final String POSIX_RENAME = "posix-rename@openssh.com";

	private static final int MAX_LINKS = 10;

	private SftpReplace() {
	}

	/**
	 * @param uploadId different for each device, so that two devices never write to the same temporary file. It stays
	 *                 the same on one device, so that the next upload cleans up after an interrupted one.
	 * @param expectedSha256 hex SHA-256 which the file on the server must still have, {@link #NO_FILE} if there must
	 *                       not be a file, or null to replace whatever is there
	 * @return false if the file on the server is not the expected one. It is not changed then.
	 */
	static boolean replace(ChannelSftp c, String path, byte[] data, String uploadId, String expectedSha256)
			throws SftpException, IOException {
		// Renaming over a symbolic link would replace the link and leave the real file as it was
		String targetPath = followLinks(c, path);
		SftpATTRS oldAttrs = statOrNull(c, targetPath);

		// Complete uploads get this name before the old file is removed, on servers which can't replace it in one step
		String completePath = targetPath + "." + uploadId + ".new";
		if (c.getExtension(POSIX_RENAME) == null && statOrNull(c, completePath) != null) {
			if (oldAttrs == null) {
				// The connection was lost right after removing the old file, so this is the database
				c.rename(completePath, targetPath);
				oldAttrs = statOrNull(c, targetPath);
			} else {
				c.rm(completePath);
			}
		}

		String tmpPath = targetPath + "." + uploadId + ".tmp";
		// Remove a leftover first. A lost connection which is still open on the server could otherwise write into the new file.
		removeQuietly(c, tmpPath);
		try {
			c.put(new ByteArrayInputStream(data), tmpPath);
			if (oldAttrs != null) {
				keepPermissions(c, oldAttrs, tmpPath);
			}

			if (expectedSha256 != null && !expectedSha256.equalsIgnoreCase(currentSha256(c, targetPath))) {
				removeQuietly(c, tmpPath);
				return false;
			}

			if (oldAttrs != null && c.getExtension(POSIX_RENAME) == null) {
				// This server can't rename over an existing file. From here on, the new file may be the only one.
				c.rename(tmpPath, completePath);
				c.rm(targetPath);
				c.rename(completePath, targetPath);
			} else {
				c.rename(tmpPath, targetPath);
			}
			return true;
		} catch (SftpException | IOException | RuntimeException e) {
			removeQuietly(c, tmpPath);
			throw e;
		}
	}

	private static String followLinks(ChannelSftp c, String path) throws SftpException {
		for (int i = 0; i < MAX_LINKS; i++) {
			try {
				if (!c.lstat(path).isLink()) {
					return path;
				}
			} catch (SftpException e) {
				if (e.id == ChannelSftp.SSH_FX_NO_SUCH_FILE) {
					return path;
				}
				throw e;
			}
			String target = c.readlink(path);
			path = target.startsWith("/") ? target : path.substring(0, path.lastIndexOf('/') + 1) + target;
		}
		throw new SftpException(ChannelSftp.SSH_FX_FAILURE, "Too many symbolic links: " + path);
	}

	private static SftpATTRS statOrNull(ChannelSftp c, String path) throws SftpException {
		try {
			return c.stat(path);
		} catch (SftpException e) {
			if (e.id == ChannelSftp.SSH_FX_NO_SUCH_FILE) {
				return null;
			}
			throw e;
		}
	}

	private static void keepPermissions(ChannelSftp c, SftpATTRS oldAttrs, String tmpPath) {
		if ((oldAttrs.getFlags() & SftpATTRS.SSH_FILEXFER_ATTR_PERMISSIONS) == 0) {
			return;
		}
		try {
			// Without setuid, setgid and sticky, which make no sense for a database
			c.chmod(oldAttrs.getPermissions() & 0777, tmpPath);
		} catch (SftpException e) {
			// Some servers don't support permissions. The upload itself is fine.
		}
	}

	private static String currentSha256(ChannelSftp c, String path) throws SftpException, IOException {
		MessageDigest digest;
		try {
			digest = MessageDigest.getInstance("SHA-256");
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
		try (InputStream in = new DigestInputStream(c.get(path), digest)) {
			byte[] buffer = new byte[8192];
			while (in.read(buffer) != -1) {
				// DigestInputStream updates the digest
			}
		} catch (SftpException e) {
			if (e.id == ChannelSftp.SSH_FX_NO_SUCH_FILE) {
				return NO_FILE;
			}
			throw e;
		}
		StringBuilder hex = new StringBuilder();
		for (byte b : digest.digest()) {
			hex.append(String.format("%02x", b));
		}
		return hex.toString();
	}

	private static void removeQuietly(ChannelSftp c, String path) {
		try {
			c.rm(path);
		} catch (SftpException e) {
			// Usually there is no such file
		}
	}
}
