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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.jcraft.jsch.ChannelSftp;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;

import org.apache.sshd.common.file.virtualfs.VirtualFileSystemFactory;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.apache.sshd.sftp.SftpModuleProperties;
import org.apache.sshd.sftp.server.FileHandle;
import org.apache.sshd.sftp.server.Handle;
import org.apache.sshd.sftp.server.SftpEventListener;
import org.apache.sshd.sftp.server.SftpSubsystemFactory;
import org.apache.sshd.server.session.ServerSession;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.CopyOption;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** Runs against a real SFTP server in the same process. */
public class SftpReplaceTest {
	private static final byte[] OLD = "old".getBytes(StandardCharsets.UTF_8);
	private static final byte[] NEW = "new".getBytes(StandardCharsets.UTF_8);
	private static final byte[] OTHER = "from another device".getBytes(StandardCharsets.UTF_8);

	@Rule
	public final TemporaryFolder folder = new TemporaryFolder();

	private SshServer server;
	private Session session;
	private Path root;
	private Path database;
	/** Runs on the server after the upload was written, before anything else happens */
	private Runnable afterUpload = () -> { };
	private boolean breakUpload;
	/** Breaks the connection when the new file gets the name of the database */
	private boolean breakRename;
	private final List<String> removed = Collections.synchronizedList(new ArrayList<>());

	@Before
	public void setUp() throws Exception {
		root = folder.getRoot().toPath().toRealPath();
		database = root.resolve("db.kdbx");
		Files.write(database, OLD);

		SftpSubsystemFactory sftp = new SftpSubsystemFactory();
		sftp.addSftpEventListener(new SftpEventListener() {
			@Override
			public void writing(ServerSession session, String remoteHandle, FileHandle localHandle, long offset,
					byte[] data, int dataOffset, int dataLen) throws IOException {
				if (breakUpload && offset > 0) {
					session.close(true);
					throw new IOException("connection lost");
				}
			}

			@Override
			public void closed(ServerSession session, String remoteHandle, Handle localHandle, Throwable thrown) {
				if (localHandle.getFile().toString().endsWith(".tmp")) {
					afterUpload.run();
				}
			}

			@Override
			public void moving(ServerSession session, Path source, Path target, Collection<CopyOption> options)
					throws IOException {
				if (breakRename && target.getFileName().toString().equals("db.kdbx")) {
					session.close(true);
					throw new IOException("connection lost");
				}
			}

			@Override
			public void removing(ServerSession session, Path path, boolean isDirectory) {
				removed.add(path.getFileName().toString());
			}
		});
		server = SshServer.setUpDefaultServer();
		server.setHost("127.0.0.1");
		server.setKeyPairProvider(new SimpleGeneratorHostKeyProvider());
		server.setPasswordAuthenticator((user, password, s) -> true);
		server.setFileSystemFactory(new VirtualFileSystemFactory(root));
		server.setSubsystemFactories(Collections.singletonList(sftp));
		server.start();
	}

	@After
	public void tearDown() throws Exception {
		if (session != null) {
			session.disconnect();
		}
		server.stop(true);
	}

	private ChannelSftp connect() throws Exception {
		session = new JSch().getSession("user", "127.0.0.1", server.getPort());
		session.setPassword("password");
		session.setConfig("StrictHostKeyChecking", "no");
		session.connect(10000);
		ChannelSftp channel = (ChannelSftp) session.openChannel("sftp");
		channel.connect(10000);
		return channel;
	}

	private static String sha256(byte[] data) throws Exception {
		StringBuilder hex = new StringBuilder();
		for (byte b : MessageDigest.getInstance("SHA-256").digest(data)) {
			// The app's hashes are upper case
			hex.append(String.format("%02X", b));
		}
		return hex.toString();
	}

	private void overwriteOnServer(byte[] data) {
		try {
			Files.write(database, data);
		} catch (IOException e) {
			throw new IllegalStateException(e);
		}
	}

	private List<String> filesOnServer() throws IOException {
		try (Stream<Path> files = Files.list(root)) {
			return files.map(f -> f.getFileName().toString()).sorted().collect(Collectors.toList());
		}
	}

	@Test
	public void replacesExpectedFileWithoutRemovingItFirst() throws Exception {
		Files.setPosixFilePermissions(database, PosixFilePermissions.fromString("rw-r-----"));
		assertTrue(SftpReplace.replace(connect(), "/db.kdbx", NEW, "a", sha256(OLD)));
		assertArrayEquals(NEW, Files.readAllBytes(database));
		assertEquals("rw-r-----", PosixFilePermissions.toString(Files.getPosixFilePermissions(database)));
		assertEquals(List.of("db.kdbx"), filesOnServer());
		assertFalse(removed.contains("db.kdbx"));
	}

	@Test
	public void keepsChangeMadeDuringUpload() throws Exception {
		afterUpload = () -> overwriteOnServer(OTHER);
		assertFalse(SftpReplace.replace(connect(), "/db.kdbx", NEW, "a", sha256(OLD)));
		assertArrayEquals(OTHER, Files.readAllBytes(database));
		assertEquals(List.of("db.kdbx"), filesOnServer());
	}

	@Test
	public void withoutExpectedHashReplacesAnyFile() throws Exception {
		assertTrue(SftpReplace.replace(connect(), "/db.kdbx", NEW, "a", null));
		assertArrayEquals(NEW, Files.readAllBytes(database));
	}

	@Test
	public void createsNewFile() throws Exception {
		Files.delete(database);
		assertTrue(SftpReplace.replace(connect(), "/db.kdbx", NEW, "a", null));
		assertArrayEquals(NEW, Files.readAllBytes(database));
	}

	@Test
	public void missingFileIsNotTheExpectedOne() throws Exception {
		Files.delete(database);
		assertFalse(SftpReplace.replace(connect(), "/db.kdbx", NEW, "a", sha256(OLD)));
		assertEquals(List.of(), filesOnServer());
	}

	@Test
	public void restoresMissingFileOnlyIfItIsStillMissing() throws Exception {
		assertFalse(SftpReplace.replace(connect(), "/db.kdbx", NEW, "a", SftpReplace.NO_FILE));
		assertArrayEquals(OLD, Files.readAllBytes(database));
		Files.delete(database);
		assertTrue(SftpReplace.replace(connect(), "/db.kdbx", NEW, "a", SftpReplace.NO_FILE));
		assertArrayEquals(NEW, Files.readAllBytes(database));
	}

	@Test
	public void interruptedUploadKeepsOldFileAndIsCleanedUpLater() throws Exception {
		byte[] large = new byte[1024 * 1024];
		new Random(1).nextBytes(large);
		breakUpload = true;
		ChannelSftp broken = connect();
		assertThrows(Exception.class, () -> SftpReplace.replace(broken, "/db.kdbx", large, "a", sha256(OLD)));
		assertArrayEquals(OLD, Files.readAllBytes(database));

		breakUpload = false;
		assertTrue(SftpReplace.replace(connect(), "/db.kdbx", large, "a", sha256(OLD)));
		assertArrayEquals(large, Files.readAllBytes(database));
		assertEquals(List.of("db.kdbx"), filesOnServer());
	}

	@Test
	public void writesToTheFileBehindSymbolicLink() throws Exception {
		Path link = root.resolve("link.kdbx");
		Files.createSymbolicLink(link, Path.of("db.kdbx"));
		assertTrue(SftpReplace.replace(connect(), "/link.kdbx", NEW, "a", sha256(OLD)));
		assertTrue(Files.isSymbolicLink(link));
		assertArrayEquals(NEW, Files.readAllBytes(database));
	}

	@Test
	public void worksOnServerWithoutReplacingRename() throws Exception {
		SftpModuleProperties.OPENSSH_EXTENSIONS.set(server, "fsync@openssh.com=1");
		ChannelSftp channel = connect();
		assertNull(channel.getExtension("posix-rename@openssh.com"));
		assertTrue(SftpReplace.replace(channel, "/db.kdbx", NEW, "a", sha256(OLD)));
		assertArrayEquals(NEW, Files.readAllBytes(database));
		assertEquals(List.of("db.kdbx"), filesOnServer());
	}

	@Test
	public void restoresDatabaseIfConnectionBrokeWhileReplacingIt() throws Exception {
		SftpModuleProperties.OPENSSH_EXTENSIONS.set(server, "fsync@openssh.com=1");
		breakRename = true;
		ChannelSftp broken = connect();
		assertThrows(Exception.class, () -> SftpReplace.replace(broken, "/db.kdbx", NEW, "a", sha256(OLD)));
		assertEquals(List.of("db.kdbx.a.new"), filesOnServer());

		// The database is back, so nothing is uploaded without merging it first
		breakRename = false;
		assertFalse(SftpReplace.replace(connect(), "/db.kdbx", OTHER, "a", SftpReplace.NO_FILE));
		assertArrayEquals(NEW, Files.readAllBytes(database));
		assertEquals(List.of("db.kdbx"), filesOnServer());
		assertTrue(SftpReplace.replace(connect(), "/db.kdbx", OTHER, "a", sha256(NEW)));
		assertArrayEquals(OTHER, Files.readAllBytes(database));
	}
}
