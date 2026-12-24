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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UnsupportedEncodingException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.security.KeyFactory;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.Vector;

import com.jcraft.jsch.Channel;
import com.jcraft.jsch.ChannelSftp;
import com.jcraft.jsch.ChannelSftp.LsEntry;
import com.jcraft.jsch.Identity;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.Logger;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.SftpATTRS;
import com.jcraft.jsch.SocketFactory;
import com.jcraft.jsch.SftpException;
import com.jcraft.jsch.UserInfo;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.util.Log;

@SuppressWarnings("unused")  // Exposed by JavaFileStorageBindings
public class SftpStorage extends JavaFileStorageBase {
	private static volatile boolean sEd25519Configured = false;
	private static volatile String sEd25519Status = "uninitialized";

	private static void ensureAndroidEd25519Configured() {
		if (sEd25519Configured) {
			return;
		}
		synchronized (SftpStorage.class) {
			if (sEd25519Configured) {
				return;
			}
			try {
				// JSch 2.27.2 ships com.jcraft.jsch.jce.SignatureEd25519 as a Multi-Release JAR
				// class whose base version throws UnsupportedOperationException on Android D8/R8.
				// JSch looks up the Ed25519 SignatureEdDSA implementation under the config key
				// "ssh-ed25519" (used by both KeyPairEdDSA and Session CheckSignatures).
				Signature.getInstance("Ed25519");
				KeyFactory.getInstance("Ed25519");
				JSch.setConfig("ssh-ed25519", AndroidSignatureEd25519.class.getName());
				sEd25519Status = "android-jca";
			} catch (Throwable t) {
				sEd25519Status = "default(" + t.getClass().getSimpleName() + ")";
				Log.w(TAG, "Platform Ed25519 JCA unavailable; leaving default JSch ssh-ed25519: " + t.getMessage());
			}
			sEd25519Configured = true;
		}
	}

	@FunctionalInterface
	interface ValueResolver<T> {
		/**
		 * Takes a raw value and resolves it to either a String containing the String representation
		 * of that value, or null. The latter signifying that the raw value could not be "resolved".
		 *
		 * @param value
		 * @return String, or null if not resolvable
		 */
		String resolve(T value);
	}

	public static final int DEFAULT_SFTP_PORT = 22;
	public static final int UNSET_SFTP_CONNECT_TIMEOUT = -1;
	private static final String SFTP_CONNECT_TIMEOUT_OPTION_NAME = "connectTimeout";
	private static final String SFTP_KEYNAME_OPTION_NAME = "key";
	private static final String SFTP_KEYPASSPHRASE_OPTION_NAME = "phrase";
	public static final String VAULT_KEY_PREFIX = "vault:";

	public static final String SSH_CFG_KEX = "kex";
	public static final String SSH_CFG_SERVER_HOST_KEY = "server_host_key";
	private static final Set<String> SSH_CFG_CSV_EXPANDABLE = Set.of(SSH_CFG_KEX, SSH_CFG_SERVER_HOST_KEY);
	private static final ValueResolver<Integer> cTimeoutResolver = c ->
			c == null || c == UNSET_SFTP_CONNECT_TIMEOUT ? null : String.valueOf(c);

	private static final ValueResolver<String> nonBlankStringResolver = s ->
			s == null || s.isBlank() ? null : s;

	private static final String TAG = "KP2AJFS";
	private static final String THREAD_TAG = TAG + "[thread]";
	private static final Object UPLOAD_LOCK = new Object();
	private static final int SERVER_ALIVE_INTERVAL_MS = 30_000;
	private JSch jsch;
	private volatile VaultSshIdentityProvider _vaultSshIdentityProvider;

	public static boolean isVaultKeyName(String keyName) {
		if (keyName == null) {
			return false;
		}
		String trimmed = keyName.trim();
		return trimmed.length() >= VAULT_KEY_PREFIX.length()
				&& trimmed.regionMatches(true, 0, VAULT_KEY_PREFIX, 0, VAULT_KEY_PREFIX.length());
	}

	@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
	public void setVaultSshIdentityProvider(VaultSshIdentityProvider provider) {
		_vaultSshIdentityProvider = provider;
	}

	public class ConnectionInfo
	{
		public String host;
		public String username;
		public String password;
		public String localPath;
		public String keyName;
		public String keyPassphrase;
		public int port;
		public int connectTimeoutSec = UNSET_SFTP_CONNECT_TIMEOUT;
		public final Map<String, String> configOpts = new HashMap<>();


		public String toString() {
			return "ConnectionInfo{host=" + host + ",port=" + port + ",user=" + username +
					",pwd=<hidden>,localPath=" + localPath + ",key=" + keyName +
					",phrase=<hidden>,connectTimeout=" + connectTimeoutSec +
					",cfgOpts=" + configOpts +
					"}";
		}
	}

	private static Map<String, String> buildOptionMap(ConnectionInfo ci, boolean includeSensitive) {
		OptionMapBuilder b = new OptionMapBuilder()
				.addOption(SFTP_CONNECT_TIMEOUT_OPTION_NAME, ci.connectTimeoutSec, cTimeoutResolver)
				.addOption(SFTP_KEYNAME_OPTION_NAME, ci.keyName, nonBlankStringResolver);
		// Assume all config options are not sensitive and use the same resolver...
		for (Map.Entry<String, String> entry : ci.configOpts.entrySet()) {
			b.addOption(entry.getKey(), entry.getValue(), nonBlankStringResolver);
		}
		if (includeSensitive) {
			b.addOption(SFTP_KEYPASSPHRASE_OPTION_NAME, ci.keyPassphrase, nonBlankStringResolver);
		}
		return b.build();
	}

	Context _appContext;
	private final SftpPublicPrivateKeyUtils _keyUtils;

	public SftpStorage(Context appContext) {
		_appContext = appContext;
		_keyUtils = new SftpPublicPrivateKeyUtils(getBaseDir());
	}

	private static final String SFTP_PROTOCOL_ID = "sftp";

	@Override
	public boolean checkForFileChangeFast(String path,
			String previousFileVersion) throws Exception {
		String currentVersion = getCurrentFileVersionFast(path);
		if (currentVersion == null)
			return false;
		return currentVersion.equals(previousFileVersion) == false;
	}

	@Override
	public String getCurrentFileVersionFast(String path) {

		return null; // no simple way to get the version "fast"
	}

	@Override
	public InputStream openFileForRead(String path) throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(path);
		ChannelSftp c = init(cInfo);

		try {
			byte[] buff = new byte[8000];

			int bytesRead = 0;

			InputStream in = c.get(cInfo.localPath);
			ByteArrayOutputStream bao = new ByteArrayOutputStream();

			while ((bytesRead = in.read(buff)) != -1) {
				bao.write(buff, 0, bytesRead);
			}

			byte[] data = bao.toByteArray();

			ByteArrayInputStream bin = new ByteArrayInputStream(data);
			c.getSession().disconnect();

			return bin;

		} catch (Exception e) {
			tryDisconnect(c);
			throw convertException(e);
		}
	}

	private void tryDisconnect(ChannelSftp c) {
		try {
			c.getSession().disconnect();
		} catch (JSchException je) {

		}
	}

	@Override
	public void uploadFile(String path, byte[] data, boolean writeTransactional)
			throws Exception {
		// Writing directly to the file could leave an incomplete one, so do not offer it, whatever the settings say
		replaceFile(path, data, null);
	}

	/**
	 * Replaces the file in one step, if the file on the server is still the expected one.
	 *
	 * @param expectedSha256 hex SHA-256 of the file on the server, empty if there must not be a file,
	 *                       or null to replace whatever is there
	 * @return false if another device changed the file. It is not replaced then.
	 */
	@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
	public boolean replaceFile(String path, byte[] data, String expectedSha256) throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(path);
		ChannelSftp c = init(cInfo);
		try {
			// One at a time, because all uploads of this device use the same temporary name
			synchronized (UPLOAD_LOCK) {
				return SftpReplace.replace(c, cInfo.localPath, data, getUploadId(), expectedSha256);
			}
		} finally {
			tryDisconnect(c);
		}
	}

	private String getUploadId() {
		SharedPreferences prefs = _appContext.getSharedPreferences("sftp_storage", Context.MODE_PRIVATE);
		String id = prefs.getString("upload_id", null);
		if (id == null) {
			id = UUID.randomUUID().toString().substring(0, 13);
			prefs.edit().putString("upload_id", id).commit();
		}
		return id;
	}

	@Override
	public String createFolder(String parentPath, String newDirName)
			throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(parentPath);
		try {
			ChannelSftp c = init(cInfo);
			String newPath = concatPaths(cInfo.localPath, newDirName);
			c.mkdir(newPath);
			tryDisconnect(c);

			return buildFullPath(cInfo.host, cInfo.port, newPath,
					cInfo.username, cInfo.password, cInfo.connectTimeoutSec,
					cInfo.keyName, cInfo.keyPassphrase,
					cInfo.configOpts.get(SSH_CFG_KEX),
					cInfo.configOpts.get(SSH_CFG_SERVER_HOST_KEY));
		} catch (Exception e) {
			throw convertException(e);
		}

	}

	private String extractUserPwdHostPort(String path) {
	    String withoutProtocol = path
				.substring(getProtocolPrefix().length());
		return withoutProtocol.substring(0, withoutProtocol.indexOf("/"));
	}

	private String extractSessionPath(String newPath) {
		String withoutProtocol = newPath
				.substring(getProtocolPrefix().length());
		int pathStartIdx = withoutProtocol.indexOf("/");
		int pathEndIdx = withoutProtocol.indexOf("?");
		if (pathEndIdx < 0) {
			pathEndIdx = withoutProtocol.length();
		}
		return withoutProtocol.substring(pathStartIdx, pathEndIdx);
	}

	private Map<String, String> extractOptionsMap(String path) throws UnsupportedEncodingException {
		String withoutProtocol = path
				.substring(getProtocolPrefix().length());

		Map<String, String> options = new HashMap<>();

		int extraOptsIdx = withoutProtocol.indexOf("?");
		if (extraOptsIdx > 0 && extraOptsIdx + 1 < withoutProtocol.length()) {
			String optsString = withoutProtocol.substring(extraOptsIdx + 1);
			String[] parts = optsString.split("&");
			for (String p : parts) {
				int sepIdx = p.indexOf('=');
				if (sepIdx > 0) {
					String key = decode(p.substring(0, sepIdx));
					String value = decode(p.substring(sepIdx + 1));
					options.put(key, value);
				} else {
					options.put(decode(p), "true");
				}
			}
		}
		return options;
	}

	private String concatPaths(String parentPath, String newDirName) {
		StringBuilder fp = new StringBuilder(parentPath);
		if (!parentPath.endsWith("/"))
			fp.append("/");
		return fp.append(newDirName).toString();
	}

	@Override
	public String createFilePath(final String parentUri, String newFileName)
			throws Exception {

		String parentPath = parentUri;
		String params = null;
		int paramsIdx = parentUri.lastIndexOf("?");
		if (paramsIdx > 0) {
			params = parentUri.substring(paramsIdx);
			parentPath = parentPath.substring(0, paramsIdx);
		}

		String newPath = concatPaths(parentPath, newFileName);

		if (params != null) {
			newPath += params;
		}
		return newPath;
	}

	@Override
	public List<FileEntry> listFiles(String parentPath) throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(parentPath);
		ChannelSftp c = init(cInfo);

		return listFiles(parentPath, c);
	}

	private void setFromAttrs(FileEntry fileEntry, SftpATTRS attrs) {
		fileEntry.isDirectory = attrs.isDir();
		fileEntry.canRead = true; // currently not inferred from the
									// permissions.
		fileEntry.canWrite = true; // currently not inferred from the
									// permissions.
		fileEntry.lastModifiedTime = ((long) attrs.getMTime()) * 1000;
		if (fileEntry.isDirectory)
			fileEntry.sizeInBytes = 0;
		else
			fileEntry.sizeInBytes = attrs.getSize();
	}

	private Exception convertException(Exception e) {

		if (SftpException.class.isAssignableFrom(e.getClass()) )
		{
			SftpException sftpEx = (SftpException)e;
			if (sftpEx.id == ChannelSftp.SSH_FX_NO_SUCH_FILE)
				return new FileNotFoundException(sftpEx.getMessage());
		}

		return e;

	}

	@Override
	public FileEntry getFileEntry(String filename) throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(filename);
		ChannelSftp c = init(cInfo);
		try {
			FileEntry fileEntry = new FileEntry();
			SftpATTRS attr = c.stat(cInfo.localPath);
			setFromAttrs(fileEntry, attr);

			// Full URI
			fileEntry.path = filename;

			fileEntry.displayName = getFilename(cInfo.localPath);

			tryDisconnect(c);

			return fileEntry;
		} catch (Exception e) {
			logDebug("Exception in getFileEntry! " + e);
			tryDisconnect(c);
			throw convertException(e);
		}
	}

	@Override
	public void delete(String path) throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(path);
		ChannelSftp c = init(cInfo);

		delete(path, c);
	}

	private void delete(String path, ChannelSftp c) throws Exception {
		String sessionLocalPath = extractSessionPath(path);
		try {
			if (c.stat(sessionLocalPath).isDir())
			{
				List<FileEntry> contents = listFiles(path, c);
				for (FileEntry fe: contents)
				{
					delete(fe.path, c);
				}
				c.rmdir(sessionLocalPath);
			}
			else
			{
				c.rm(sessionLocalPath);
			}
		} catch (Exception e) {
			tryDisconnect(c);
			throw convertException(e);
		}

	}

	private List<FileEntry> listFiles(String path, ChannelSftp c) throws Exception {

		try {
			List<FileEntry> res = new ArrayList<FileEntry>();
			@SuppressWarnings("rawtypes")
			java.util.Vector vv = c.ls(extractSessionPath(path));
			if (vv != null) {
				for (int ii = 0; ii < vv.size(); ii++) {

					Object obj = vv.elementAt(ii);
					if (obj instanceof com.jcraft.jsch.ChannelSftp.LsEntry) {
						LsEntry lsEntry = (com.jcraft.jsch.ChannelSftp.LsEntry) obj;

						if ((lsEntry.getFilename().equals("."))
								||(lsEntry.getFilename().equals(".."))
								)
							continue;

						FileEntry fileEntry = new FileEntry();
						fileEntry.displayName = lsEntry.getFilename();
						fileEntry.path = createFilePath(path, fileEntry.displayName);
						SftpATTRS attrs = lsEntry.getAttrs();
						setFromAttrs(fileEntry, attrs);
						res.add(fileEntry);
					}

				}
			}
			return res;
		} catch (Exception e) {
			tryDisconnect(c);
			throw convertException(e);
		}
	}

	@Override
	public void startSelectFile(
			JavaFileStorage.FileStorageSetupInitiatorActivity activity,
			boolean isForSave, int requestCode) {
		activity.performManualFileSelect(isForSave, requestCode, getProtocolId());
	}

	@Override
	protected String decode(String encodedString)
			throws UnsupportedEncodingException {
		return java.net.URLDecoder.decode(encodedString, UTF_8);
	}

	@Override
	protected String encode(final String unencoded)
			throws UnsupportedEncodingException {
		return java.net.URLEncoder.encode(unencoded, UTF_8);
	}


	ChannelSftp init(ConnectionInfo cInfo) throws JSchException, UnsupportedEncodingException {
		Log.d(TAG, "init SFTP");
		ensureAndroidEd25519Configured();

		String base_dir = getBaseDir();

		if (isVaultKeyName(cInfo.keyName)) {
			JSch localJsch = new JSch();
			localJsch.setKnownHosts(base_dir + "/known_hosts");

			VaultSshIdentityProvider provider = _vaultSshIdentityProvider;
			String selector = cInfo.keyName.trim().substring(VAULT_KEY_PREFIX.length());
			VaultSshIdentity[] identities = provider != null
					? provider.resolveIdentities(selector, cInfo.host, cInfo.port, cInfo.username)
					: null;

			if (identities == null || identities.length == 0) {
				throw new JSchException("Vault SSH key unavailable. Unlock the database or check the selected SSH Key entry.");
			}

			int loadedCount = 0;
			JSchException lastLoadError = null;
			try {
				for (VaultSshIdentity id : identities) {
					if (id == null || id.privateKey == null || id.privateKey.length == 0) {
						continue;
					}
					String identityName = (id.name != null && !id.name.isEmpty()) ? id.name : "vault-ssh-key";
					try {
						localJsch.addIdentity(identityName, id.privateKey, id.publicKey, id.passphrase);
						loadedCount++;
					} catch (JSchException je) {
						lastLoadError = je;
					}
				}

				if (loadedCount == 0) {
					if (lastLoadError != null) {
						throw new JSchException("Failed to load vault SSH key (" + lastLoadError.getMessage() + ")", lastLoadError);
					}
					throw new JSchException("No valid SSH private key could be loaded from the vault.");
				}

				int decryptedCount = 0;
				List<String> identityDetails = new ArrayList<>();
				Vector<Identity> repoIdentities = localJsch.getIdentityRepository().getIdentities();
				if (repoIdentities != null) {
					for (Identity repoId : repoIdentities) {
						if (repoId == null) {
							continue;
						}
						boolean encrypted = repoId.isEncrypted();
						if (!encrypted) {
							decryptedCount++;
						}
						String alg = repoId.getAlgName();
						identityDetails.add(repoId.getName() + "[" + (alg != null ? alg : "unknown") + ",enc=" + encrypted + "]");
					}
				}

				if (decryptedCount == 0 && !identityDetails.isEmpty()) {
					throw new JSchException("Vault SSH key is encrypted and could not be decrypted with the entry's Passphrase ("
							+ String.join(", ", identityDetails) + ").");
				}

				Log.e(THREAD_TAG, "getting session...");
				Session session = localJsch.getSession(cInfo.username, cInfo.host, cInfo.port);
				sessionConfigure(session, cInfo);
				try {
					sessionConnect(session, cInfo);
				} catch (JSchException connectEx) {
					String detail = " (vault:" + selector + ", tried " + loadedCount + "/" + identities.length
							+ ": " + String.join(", ", identityDetails)
							+ ", ed25519=" + sEd25519Status
							+ (lastLoadError != null ? "; loadErr=" + lastLoadError.getMessage() : "") + ")";
					throw new JSchException(connectEx.getMessage() + detail, connectEx);
				}

				Channel channel = session.openChannel("sftp");
				channel.connect();
				return (ChannelSftp) channel;
			} finally {
				for (VaultSshIdentity id : identities) {
					if (id != null) {
						id.wipe();
					}
				}
				try {
					localJsch.removeAllIdentity();
				} catch (JSchException ignored) {
				}
			}
		}

		jsch = new JSch();
		jsch.setKnownHosts(base_dir + "/known_hosts");

		String key_filepath = _keyUtils.resolveKeyFilePath(jsch, cInfo.keyName);

		if (key_filepath != null) {
			try {
				jsch.addIdentity(key_filepath);
			} catch (java.lang.Exception e) {

			}
		}

		Log.e(THREAD_TAG, "getting session...");
		Session session = jsch.getSession(cInfo.username, cInfo.host, cInfo.port);

		sessionConfigure(session, cInfo);
		sessionConnect(session, cInfo);

		Channel channel = session.openChannel("sftp");
		channel.connect();
		ChannelSftp c = (ChannelSftp) channel;

		return c;

	}

	/**
	 * Socket factory which tries all addresses a host name resolves to (e.g. AAAA and A records)
	 * one after the other. JSch's default only uses the first address, so a broken IPv6 route
	 * made the connection fail although the IPv4 address would work.
	 */
	static class FallbackSocketFactory implements SocketFactory {
		// per-address timeout used for all but the last address if the user did not set a timeout,
		// so that a dead address does not block the fallback to the next one for minutes
		private static final int DEFAULT_ADDRESS_TIMEOUT_MS = 10000;
		private static final java.util.concurrent.ConcurrentHashMap<String, InetAddress> LAST_WORKING_ADDRESS =
				new java.util.concurrent.ConcurrentHashMap<>();
		private final int connectTimeoutMs;

		FallbackSocketFactory(int connectTimeoutMs) {
			this.connectTimeoutMs = connectTimeoutMs;
		}

		@Override
		public Socket createSocket(String host, int port) throws IOException {
			InetAddress[] addresses = InetAddress.getAllByName(host);
			// try the address which worked last time first: one SFTP operation opens several
			// connections and a dead address should only cost its timeout once
			InetAddress preferred = LAST_WORKING_ADDRESS.get(host + ":" + port);
			if (preferred != null) {
				for (int i = 1; i < addresses.length; i++) {
					if (addresses[i].equals(preferred)) {
						addresses[i] = addresses[0];
						addresses[0] = preferred;
						break;
					}
				}
			}
			IOException firstError = null;
			for (int i = 0; i < addresses.length; i++) {
				boolean isLast = i == addresses.length - 1;
				int timeout = connectTimeoutMs;
				if (timeout <= 0 && !isLast) {
					timeout = DEFAULT_ADDRESS_TIMEOUT_MS;
				}
				Socket socket = new Socket();
				try {
					socket.connect(new InetSocketAddress(addresses[i], port), Math.max(timeout, 0));
					socket.setTcpNoDelay(true);
					LAST_WORKING_ADDRESS.put(host + ":" + port, addresses[i]);
					return socket;
				} catch (IOException e) {
					Log.d(TAG, "connect to " + addresses[i] + " failed: " + e);
					try {
						socket.close();
					} catch (IOException ignored) {
					}
					if (firstError == null) {
						firstError = e;
					} else {
						firstError.addSuppressed(e);
					}
				}
			}
			throw firstError != null ? firstError : new UnknownHostException(host);
		}

		@Override
		public InputStream getInputStream(Socket socket) throws IOException {
			return socket.getInputStream();
		}

		@Override
		public OutputStream getOutputStream(Socket socket) throws IOException {
			return socket.getOutputStream();
		}
	}

	private void sessionConnect(Session session, ConnectionInfo cInfo) throws JSchException {
		int timeoutMs = cInfo.connectTimeoutSec != UNSET_SFTP_CONNECT_TIMEOUT ? cInfo.connectTimeoutSec * 1000 : 0;
		session.setSocketFactory(new FallbackSocketFactory(timeoutMs));
		if (cInfo.connectTimeoutSec != UNSET_SFTP_CONNECT_TIMEOUT) {
			session.connect(cInfo.connectTimeoutSec * 1000);
		} else {
			session.connect();
		}
		// End a session whose server stopped answering, so that it does not block the next uploads
		session.setServerAliveInterval(SERVER_ALIVE_INTERVAL_MS);
	}

	private void sessionConfigure(Session session, ConnectionInfo cInfo) {
		Log.e(TAG, "creating SftpUserInfo");
		UserInfo ui = new SftpUserInfo(cInfo.password, cInfo.keyPassphrase, _appContext);
		session.setUserInfo(ui);

		if (isVaultKeyName(cInfo.keyName) && (cInfo.password == null || cInfo.password.isEmpty())) {
			session.setConfig("PreferredAuthentications", "publickey");
		} else {
			session.setConfig("PreferredAuthentications", "publickey,password");
		}

		for (Map.Entry<String, String> e : cInfo.configOpts.entrySet()) {
			String cfgKey = e.getKey();
			String before = session.getConfig(cfgKey);
			String after = e.getValue();

			if (SSH_CFG_CSV_EXPANDABLE.contains(cfgKey)) {
				SshConfigCsvValueResolver resolver = new SshConfigCsvValueResolver(cfgKey, after);
				after = resolver.resolve(before);
			}
			session.setConfig(cfgKey, after);
		}
	}

	private String getBaseDir() {
		return _appContext.getFilesDir().getAbsolutePath();
	}

	public boolean deleteCustomKey(String keyName) throws FileNotFoundException {
		return _keyUtils.deleteCustomKey(keyName);
	}

	public String[] getCustomKeyNames() {
		return _keyUtils.getCustomKeyNames();
	}

	@SuppressWarnings("unused")  // Exposed by JavaFileStorageBindings
	public String createKeyPair() throws Exception {
		return _keyUtils.createKeyPair(jsch);
	}

	@SuppressWarnings("unused")  // Exposed by JavaFileStorageBindings
	public void savePrivateKeyContent(String keyName, String keyContent) throws IOException, Exception {
		_keyUtils.savePrivateKeyContent(keyName, keyContent);
	}

	@SuppressWarnings("unused")  // Exposed by JavaFileStorageBindings
	public void setJschLogging(boolean enabled, String logFilename) {
		Logger impl = null;
		if (enabled) {
			if (logFilename != null) {
				impl = Kp2aJSchLogger.createFileLogger(logFilename);
			} else {
				impl = Kp2aJSchLogger.createAndroidLogger();
			}
		}
		JSch.setLogger(impl);
	}

	/**
	 * Exposed for testing purposes only.
	 * @param keyName
	 * @return
	 */
	public String sanitizeCustomKeyName(String keyName) {
		return _keyUtils.getSanitizedCustomKeyName(keyName);
	}

	/**
	 * Exposed for testing purposes only.
	 * @param keyContent
	 * @return
	 * @throws Exception
	 */
	public String getValidatedCustomKeyContent(String keyContent) throws Exception {
		return _keyUtils.getValidatedCustomKeyContent(keyContent);
	}

	/**
	 * Exposed for testing purposes only.
	 * @param currentValues
	 * @param spec
	 * @return
	 * @throws Exception
	 */
	public String resolveCsvValues(String currentValues, String spec) {
		return new SshConfigCsvValueResolver("test", spec)
				.resolve(currentValues);
	}

	public ConnectionInfo splitStringToConnectionInfo(String filename)
			throws UnsupportedEncodingException {

		ConnectionInfo ci = new ConnectionInfo();
		ci.host = extractUserPwdHostPort(filename);

		String userPwd = ci.host.substring(0, ci.host.indexOf('@'));
		int sepIdx = userPwd.indexOf(":");
		if (sepIdx > 0) {
			ci.username = decode(userPwd.substring(0, sepIdx));
			ci.password = decode(userPwd.substring(sepIdx + 1));
		} else {
			ci.username = decode(userPwd);
			ci.password = null;
		}

		ci.host = ci.host.substring(ci.host.indexOf('@') + 1);
		ci.port = DEFAULT_SFTP_PORT;

		int portSeparatorIndex = ci.host.lastIndexOf(':');
		if (portSeparatorIndex >= 0)
		{
			ci.port = Integer.parseInt(ci.host.substring(portSeparatorIndex + 1));
			ci.host = ci.host.substring(0, portSeparatorIndex);
		}
		// Encode/decode required to support IPv6 (colons break host:port parse logic)
		// See Bug #2350
		ci.host = decode(ci.host);

		ci.localPath = extractSessionPath(filename);

		Map<String, String> options = extractOptionsMap(filename);

		if (options.containsKey(SFTP_CONNECT_TIMEOUT_OPTION_NAME)) {
			String optVal = options.get(SFTP_CONNECT_TIMEOUT_OPTION_NAME);
			try {
				ci.connectTimeoutSec = Integer.parseInt(optVal);
			} catch (NumberFormatException nan) {
				logDebug(SFTP_CONNECT_TIMEOUT_OPTION_NAME + " option not a number: " + optVal);
			}
		}
		if (options.containsKey(SFTP_KEYNAME_OPTION_NAME)) {
			ci.keyName = options.get(SFTP_KEYNAME_OPTION_NAME);
		}
		if (options.containsKey(SFTP_KEYPASSPHRASE_OPTION_NAME)) {
			ci.keyPassphrase = options.get(SFTP_KEYPASSPHRASE_OPTION_NAME);
		}

		for (String cfgKey : SSH_CFG_CSV_EXPANDABLE) {
			if (options.containsKey(cfgKey)) {
				ci.configOpts.put(cfgKey, options.get(cfgKey));
			}
		}

		return ci;
	}

	@Override
	public void prepareFileUsage(JavaFileStorage.FileStorageSetupInitiatorActivity activity, String path, int requestCode, boolean alwaysReturnSuccess) {
		Intent intent = new Intent();
		intent.putExtra(EXTRA_PATH, path);
		activity.onImmediateResult(requestCode, RESULT_FILEUSAGE_PREPARED, intent);
	}

	@Override
	public String getProtocolId() {
		return SFTP_PROTOCOL_ID;
	}

	@Override
	public void onResume(JavaFileStorage.FileStorageSetupActivity setupAct) {

	}

	@Override
	public boolean requiresSetup(String path) {
		return false;
	}

	@Override
	public void onCreate(FileStorageSetupActivity activity,
			Bundle savedInstanceState) {

	}

	@Override
	public String getDisplayName(String path) {
		try
		{
			ConnectionInfo ci = splitStringToConnectionInfo(path);
			StringBuilder dName = new StringBuilder(getProtocolPrefix())
					.append(ci.username)
					.append("@")
					.append(ci.host)
					.append(ci.localPath);
			appendOptions(dName, buildOptionMap(ci, false));
			return dName.toString();
		}
		catch (Exception e)
		{
			return extractSessionPath(path);
		}
	}

	@Override
	public String getFilename(String path) throws Exception {
		if (path.endsWith("/"))
			path = path.substring(0, path.length()-1);
		int lastIndex = path.lastIndexOf("/");
		if (lastIndex >= 0)
			return path.substring(lastIndex + 1);
		else
			return path;
	}

	@Override
	public void onStart(FileStorageSetupActivity activity) {

	}

	@Override
	public void onActivityResult(FileStorageSetupActivity activity,
			int requestCode, int resultCode, Intent data) {


	}

	public String buildFullPath(String host, int port, String localPath,
										String username, String password,
										int connectTimeoutSec,
										String keyName, String keyPassphrase,
										String kexAlgorithms, String shkAlgorithms)
			throws UnsupportedEncodingException {

		StringBuilder uri = new StringBuilder(getProtocolPrefix()).append(encode(username));
		if (password != null) {
			uri.append(":").append(encode(password));
		}
		uri.append("@");
		// Encode/decode required to support IPv6 (colons break host:port parse logic)
		// See Bug #2350
		uri.append(encode(host));

		if (port != DEFAULT_SFTP_PORT) {
			uri.append(":").append(port);
		}
		if (localPath != null && localPath.startsWith("/")) {
			uri.append(localPath);
		}

		appendOptions(uri, new OptionMapBuilder()
				.addOption(SFTP_CONNECT_TIMEOUT_OPTION_NAME, connectTimeoutSec, cTimeoutResolver)
				.addOption(SFTP_KEYNAME_OPTION_NAME, keyName, nonBlankStringResolver)
				.addOption(SFTP_KEYPASSPHRASE_OPTION_NAME, isVaultKeyName(keyName) ? null : keyPassphrase, nonBlankStringResolver)
				.addOption(SSH_CFG_KEX, kexAlgorithms, nonBlankStringResolver)
				.addOption(SSH_CFG_SERVER_HOST_KEY, shkAlgorithms, nonBlankStringResolver)
				.build());

		return uri.toString();
	}

	private void appendOptions(StringBuilder uri, Map<String, String> opts)
			throws UnsupportedEncodingException {

		boolean first = true;
		// Sort for stability/consistency
		Set<Map.Entry<String, String>> sortedEntries = new TreeSet<>(new EntryComparator<>());
		sortedEntries.addAll(opts.entrySet());
		for (Map.Entry<String, String> me : sortedEntries) {
			if (first) {
				uri.append("?");
				first = false;
			} else {
				uri.append("&");
			}
			uri.append(encode(me.getKey())).append("=").append(encode(me.getValue()));
		}
	}


	@Override
	public void prepareFileUsage(Context appContext, String path) {
		//nothing to do

	}

	/**
	 * A comparator that compares Map.Entry objects by their keys, via natural ordering.
	 *
	 * @param <T> the Map.Entry key type, that must implement Comparable.
	 */
	private static class EntryComparator<T extends Comparable<T>> implements Comparator<Map.Entry<T, ?>> {
		@Override
		public int compare(Map.Entry<T, ?> o1, Map.Entry<T, ?> o2) {
			return o1.getKey().compareTo(o2.getKey());
		}
	}

	private static class OptionMapBuilder {
		private final Map<String, String> options = new HashMap<>();

		/**
		 * Attempts to add a raw value <code>oVal</code> to the underlying option map with key <code>oName</code>
		 * iff the <code>resolver</code> produces a non-null output when invoked using the raw value.
		 *
		 * @param oName the name/key associated with the value, if added
		 * @param oVal the raw value attempting to be added
		 * @param resolver the resolver that determines if the value will be added
		 *
		 * @return OptionMapBuilder (updated)
		 * @param <T> the raw value type
		 */
		<T> OptionMapBuilder addOption(final String oName, T oVal, ValueResolver<T> resolver) {
			String resolved = resolver.resolve(oVal);
			if (resolved != null) {
				options.put(oName, resolved);
			}
			return this;
		}

		Map<String, String> build() {
			return new HashMap<>(options);
		}
	}
}
