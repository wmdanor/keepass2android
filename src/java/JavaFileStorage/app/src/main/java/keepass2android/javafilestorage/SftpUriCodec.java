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

import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * RFC 3986 SFTP URI builder and parser backed by {@link java.net.URI}.
 * Percent-encodes {@code localPath} so filenames or user input containing
 * {@code ?}, {@code #}, {@code %}, spaces, or non-ASCII characters cannot
 * inject SFTP query options (e.g. {@code kex}, {@code server_host_key},
 * {@code key}, {@code phrase}) or truncate the path.
 */
final class SftpUriCodec {
	static final String SCHEME = "sftp";
	static final int DEFAULT_PORT = 22;
	private static final String UTF_8 = StandardCharsets.UTF_8.name();
	private static final String PATH_ENCODE_PREFIX = SCHEME + "://placeholder";

	private SftpUriCodec() {
	}

	static final class ParsedUri {
		final String username;
		final String password;
		final String host;
		final int port;
		final String localPath;
		final Map<String, String> options;

		ParsedUri(String username, String password, String host, int port,
				  String localPath, Map<String, String> options) {
			this.username = username;
			this.password = password;
			this.host = host;
			this.port = port;
			this.localPath = localPath;
			this.options = options;
		}
	}

	static String encodeLocalPath(String localPath) {
		String normalized;
		if (localPath == null || localPath.isEmpty()) {
			normalized = "/";
		} else {
			rejectControlChars(localPath, "SFTP path");
			normalized = localPath.startsWith("/") ? localPath : "/" + localPath;
		}

		try {
			URI encoded = new URI(SCHEME, "placeholder", normalized, null, null);
			String ascii = encoded.toASCIIString();
			return ascii.substring(PATH_ENCODE_PREFIX.length());
		} catch (URISyntaxException e) {
			throw new IllegalArgumentException("Invalid SFTP path", e);
		}
	}

	static String buildFullPath(String host, int port, String localPath,
								String username, String password,
								Map<String, String> options)
			throws UnsupportedEncodingException {
		if (host == null || host.isEmpty()) {
			throw new IllegalArgumentException("SFTP host is required");
		}
		if (username == null || username.isEmpty()) {
			throw new IllegalArgumentException("SFTP username is required");
		}
		if (port < 1 || port > 65535) {
			throw new IllegalArgumentException("Invalid SFTP port: " + port);
		}
		rejectControlChars(host, "SFTP host");
		rejectControlChars(username, "SFTP username");
		if (password != null) {
			rejectControlChars(password, "SFTP password");
		}

		StringBuilder uri = new StringBuilder(SCHEME)
				.append("://")
				.append(URLEncoder.encode(username, UTF_8));
		if (password != null) {
			uri.append(":").append(URLEncoder.encode(password, UTF_8));
		}
		uri.append("@");
		// Encode/decode required to support IPv6 (colons break host:port parse logic)
		// See Bug #2350
		uri.append(URLEncoder.encode(host, UTF_8));

		if (port != DEFAULT_PORT) {
			uri.append(":").append(port);
		}
		uri.append(encodeLocalPath(localPath));

		if (options != null && !options.isEmpty()) {
			appendOptions(uri, options);
		}

		String built = uri.toString();
		try {
			new URI(built);
		} catch (URISyntaxException e) {
			throw new IllegalArgumentException("Constructed invalid SFTP URI", e);
		}
		return built;
	}

	static ParsedUri parse(String sftpUri) throws UnsupportedEncodingException {
		if (sftpUri == null || sftpUri.isEmpty()) {
			throw new IllegalArgumentException("SFTP URI is empty");
		}

		final URI uri;
		try {
			uri = new URI(sftpUri);
		} catch (URISyntaxException e) {
			throw new IllegalArgumentException("Invalid SFTP URI", e);
		}

		if (!SCHEME.equalsIgnoreCase(uri.getScheme())) {
			throw new IllegalArgumentException("Unsupported URI scheme: " + uri.getScheme());
		}
		if (uri.getRawFragment() != null) {
			throw new IllegalArgumentException("Unencoded fragment is not allowed in SFTP URI");
		}

		String rawAuthority = uri.getRawAuthority();
		if (rawAuthority == null || rawAuthority.isEmpty()) {
			throw new IllegalArgumentException("SFTP URI is missing authority");
		}

		// java.net.URI treats percent-encoded IPv6 hosts (e.g. %3A%3A1, Bug #2350) as a
		// registry-based authority where getRawUserInfo() is null even though getRawAuthority()
		// holds the full authority. Because username, password, and host are URL-encoded
		// (encoding '@' as %40), a valid authority contains exactly one '@'.
		int atIdx = rawAuthority.indexOf('@');
		if (atIdx <= 0 || rawAuthority.indexOf('@', atIdx + 1) >= 0 || atIdx == rawAuthority.length() - 1) {
			throw new IllegalArgumentException("SFTP URI is missing userinfo or host");
		}

		String rawUserInfo = rawAuthority.substring(0, atIdx);
		String username;
		String password;
		int userSepIdx = rawUserInfo.indexOf(':');
		if (userSepIdx > 0) {
			username = URLDecoder.decode(rawUserInfo.substring(0, userSepIdx), UTF_8);
			password = URLDecoder.decode(rawUserInfo.substring(userSepIdx + 1), UTF_8);
		} else if (userSepIdx == 0) {
			throw new IllegalArgumentException("SFTP URI is missing username");
		} else {
			username = URLDecoder.decode(rawUserInfo, UTF_8);
			password = null;
		}
		if (username.isEmpty()) {
			throw new IllegalArgumentException("SFTP URI is missing username");
		}

		String hostPort = rawAuthority.substring(atIdx + 1);
		int port = DEFAULT_PORT;
		String rawHost = hostPort;
		int portSepIdx = hostPort.lastIndexOf(':');
		if (portSepIdx >= 0) {
			String portStr = hostPort.substring(portSepIdx + 1);
			try {
				port = Integer.parseInt(portStr);
			} catch (NumberFormatException e) {
				throw new IllegalArgumentException("Invalid SFTP port: " + portStr, e);
			}
			if (port < 1 || port > 65535) {
				throw new IllegalArgumentException("SFTP port out of range: " + port);
			}
			rawHost = hostPort.substring(0, portSepIdx);
		}

		// Encode/decode required to support IPv6 (colons break host:port parse logic)
		// See Bug #2350
		String host = URLDecoder.decode(rawHost, UTF_8);
		if (host.isEmpty()) {
			throw new IllegalArgumentException("SFTP URI is missing host");
		}

		String localPath = uri.getPath();
		if (localPath == null || localPath.isEmpty()) {
			localPath = "/";
		}
		rejectControlChars(localPath, "SFTP path");

		Map<String, String> options = parseQueryOptions(uri.getRawQuery());
		return new ParsedUri(username, password, host, port, localPath, options);
	}

	static void appendOptions(StringBuilder uri, Map<String, String> opts)
			throws UnsupportedEncodingException {
		boolean first = true;
		// Sort for stability/consistency
		Set<Map.Entry<String, String>> sortedEntries = new TreeSet<>(
				Comparator.comparing(Map.Entry::getKey));
		sortedEntries.addAll(opts.entrySet());
		for (Map.Entry<String, String> me : sortedEntries) {
			if (first) {
				uri.append("?");
				first = false;
			} else {
				uri.append("&");
			}
			uri.append(URLEncoder.encode(me.getKey(), UTF_8))
					.append("=")
					.append(URLEncoder.encode(me.getValue(), UTF_8));
		}
	}

	private static Map<String, String> parseQueryOptions(String rawQuery)
			throws UnsupportedEncodingException {
		Map<String, String> options = new HashMap<>();
		if (rawQuery == null || rawQuery.isEmpty()) {
			return options;
		}

		String[] parts = rawQuery.split("&");
		for (String p : parts) {
			if (p.isEmpty()) {
				continue;
			}
			int sepIdx = p.indexOf('=');
			if (sepIdx > 0) {
				String key = URLDecoder.decode(p.substring(0, sepIdx), UTF_8);
				String value = URLDecoder.decode(p.substring(sepIdx + 1), UTF_8);
				options.put(key, value);
			} else if (sepIdx < 0) {
				options.put(URLDecoder.decode(p, UTF_8), "true");
			}
		}
		return options;
	}

	private static void rejectControlChars(String value, String fieldName) {
		for (int i = 0; i < value.length(); i++) {
			char c = value.charAt(i);
			if (c < 0x20 || c == 0x7F) {
				throw new IllegalArgumentException(fieldName + " contains control characters");
			}
		}
	}
}
