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
	static final String SCHEME_PREFIX = SCHEME + "://";
	static final int DEFAULT_PORT = 22;
	private static final String UTF_8 = StandardCharsets.UTF_8.name();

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

	static String encodeLocalPath(String localPath) throws UnsupportedEncodingException {
		String normalized;
		if (localPath == null || localPath.isEmpty()) {
			normalized = "/";
		} else {
			rejectControlChars(localPath, "SFTP path");
			normalized = localPath.startsWith("/") ? localPath : "/" + localPath;
		}

		// Encode per segment with URLEncoder (UTF-8) and convert '+' to '%20' rather than
		// URI.toASCIIString(), which normalizes Unicode to NFC and breaks NFD filenames on
		// byte-comparing SFTP servers (e.g. macOS servers).
		String[] segments = normalized.split("/", -1);
		StringBuilder encoded = new StringBuilder(normalized.length() + 16);
		for (int i = 0; i < segments.length; i++) {
			if (i > 0) {
				encoded.append('/');
			}
			if (!segments[i].isEmpty()) {
				encoded.append(URLEncoder.encode(segments[i], UTF_8).replace("+", "%20"));
			}
		}
		return encoded.toString();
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
		rejectInvalidHostChars(host);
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
			String reason = e.getReason();
			throw new IllegalArgumentException(
					reason != null && !reason.isEmpty()
							? "Constructed invalid SFTP URI: " + reason
							: "Constructed invalid SFTP URI");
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
			String reason = e.getReason();
			throw new IllegalArgumentException(
					reason != null && !reason.isEmpty()
							? "Invalid SFTP URI: " + reason
							: "Invalid SFTP URI");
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

		final String rawUserInfo;
		final String host;
		final int port;

		if (uri.getHost() != null) {
			// Standard RFC 3986 server-based authority (hostname, IPv4, or bracketed IPv6)
			rawUserInfo = uri.getRawUserInfo();
			if (rawUserInfo == null || rawUserInfo.isEmpty()) {
				throw new IllegalArgumentException("SFTP URI is missing userinfo");
			}
			String parsedHost = uri.getHost();
			if (parsedHost.startsWith("[") && parsedHost.endsWith("]") && parsedHost.length() >= 2) {
				parsedHost = parsedHost.substring(1, parsedHost.length() - 1);
			}
			host = parsedHost;

			int uriPort = uri.getPort();
			if (uriPort == -1) {
				port = DEFAULT_PORT;
			} else if (uriPort < 1 || uriPort > 65535) {
				throw new IllegalArgumentException("SFTP port out of range: " + uriPort);
			} else {
				port = uriPort;
			}
		} else {
			// java.net.URI treats percent-encoded IPv6 hosts (e.g. %3A%3A1, Bug #2350) as a
			// registry-based authority where getHost()/getRawUserInfo() are null even though
			// getRawAuthority() holds the full authority. Because username, password, and host
			// are URL-encoded (encoding '@' as %40), a valid authority contains exactly one '@'.
			int atIdx = rawAuthority.indexOf('@');
			if (atIdx <= 0 || rawAuthority.indexOf('@', atIdx + 1) >= 0 || atIdx == rawAuthority.length() - 1) {
				throw new IllegalArgumentException("SFTP URI is missing userinfo or host");
			}
			rawUserInfo = rawAuthority.substring(0, atIdx);

			String hostPort = rawAuthority.substring(atIdx + 1);
			int parsedPort = DEFAULT_PORT;
			String rawHost = hostPort;
			int portSepIdx = hostPort.lastIndexOf(':');
			if (portSepIdx >= 0) {
				String portStr = hostPort.substring(portSepIdx + 1);
				try {
					parsedPort = Integer.parseInt(portStr);
				} catch (NumberFormatException e) {
					throw new IllegalArgumentException("Invalid SFTP port: " + portStr, e);
				}
				if (parsedPort < 1 || parsedPort > 65535) {
					throw new IllegalArgumentException("SFTP port out of range: " + parsedPort);
				}
				rawHost = hostPort.substring(0, portSepIdx);
				if (rawHost.indexOf(':') >= 0) {
					throw new IllegalArgumentException("Unencoded colon in SFTP host");
				}
			}
			port = parsedPort;
			// Encode/decode required to support IPv6 (colons break host:port parse logic)
			// See Bug #2350
			host = decodeUrlComponent(rawHost, "SFTP host");
		}

		String username;
		String password;
		int userSepIdx = rawUserInfo.indexOf(':');
		if (userSepIdx > 0) {
			username = decodeUrlComponent(rawUserInfo.substring(0, userSepIdx), "SFTP username");
			password = decodeUrlComponent(rawUserInfo.substring(userSepIdx + 1), "SFTP password");
		} else if (userSepIdx == 0) {
			throw new IllegalArgumentException("SFTP URI is missing username");
		} else {
			username = decodeUrlComponent(rawUserInfo, "SFTP username");
			password = null;
		}
		if (username.isEmpty()) {
			throw new IllegalArgumentException("SFTP URI is missing username");
		}
		if (host.isEmpty()) {
			throw new IllegalArgumentException("SFTP URI is missing host");
		}

		rejectControlChars(username, "SFTP username");
		if (password != null) {
			rejectControlChars(password, "SFTP password");
		}
		rejectControlChars(host, "SFTP host");
		rejectInvalidHostChars(host);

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
			String key = me.getKey();
			String value = me.getValue();
			if (key == null || key.isEmpty()) {
				throw new IllegalArgumentException("SFTP option key is empty");
			}
			rejectControlChars(key, "SFTP option key");
			if (value != null) {
				rejectControlChars(value, "SFTP option value");
			}
			if (first) {
				uri.append("?");
				first = false;
			} else {
				uri.append("&");
			}
			uri.append(URLEncoder.encode(key, UTF_8))
					.append("=")
					.append(URLEncoder.encode(value != null ? value : "", UTF_8));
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
				String key = decodeUrlComponent(p.substring(0, sepIdx), "SFTP option key");
				String value = decodeUrlComponent(p.substring(sepIdx + 1), "SFTP option value");
				rejectControlChars(key, "SFTP option key");
				rejectControlChars(value, "SFTP option value");
				options.put(key, value);
			} else if (sepIdx < 0) {
				String key = decodeUrlComponent(p, "SFTP option key");
				rejectControlChars(key, "SFTP option key");
				options.put(key, "true");
			}
		}
		return options;
	}

	/**
	 * One-time migration for SFTP URIs saved by earlier versions that stored {@code localPath}
	 * without percent-encoding (e.g. spaces, brackets, bare {@code %}, {@code #}, or literal
	 * {@code %25}). Callers must gate this behind a persistent one-time marker so newly encoded
	 * URIs are never double-encoded.
	 */
	static String migrateLegacyUri(String legacyUri) throws UnsupportedEncodingException {
		if (legacyUri == null || !legacyUri.regionMatches(true, 0, SCHEME_PREFIX, 0, SCHEME_PREFIX.length())) {
			return legacyUri;
		}

		String withoutProtocol = legacyUri.substring(SCHEME_PREFIX.length());
		int queryIdx = withoutProtocol.indexOf('?');
		String beforeQuery = queryIdx >= 0 ? withoutProtocol.substring(0, queryIdx) : withoutProtocol;
		int pathStartIdx = beforeQuery.indexOf('/');
		String rawAuthority = pathStartIdx >= 0 ? beforeQuery.substring(0, pathStartIdx) : beforeQuery;
		String rawLocalPath = pathStartIdx >= 0 ? beforeQuery.substring(pathStartIdx) : "/";
		String rawQuery = queryIdx >= 0 ? withoutProtocol.substring(queryIdx + 1) : null;

		int atIdx = rawAuthority.indexOf('@');
		if (atIdx <= 0 || rawAuthority.indexOf('@', atIdx + 1) >= 0 || atIdx == rawAuthority.length() - 1) {
			throw new IllegalArgumentException("Legacy SFTP URI is missing userinfo or host");
		}
		String rawUserInfo = rawAuthority.substring(0, atIdx);
		String username;
		String password;
		int userSepIdx = rawUserInfo.indexOf(':');
		if (userSepIdx > 0) {
			username = decodeUrlComponent(rawUserInfo.substring(0, userSepIdx), "SFTP username");
			password = decodeUrlComponent(rawUserInfo.substring(userSepIdx + 1), "SFTP password");
		} else if (userSepIdx == 0) {
			throw new IllegalArgumentException("Legacy SFTP URI is missing username");
		} else {
			username = decodeUrlComponent(rawUserInfo, "SFTP username");
			password = null;
		}

		String hostPort = rawAuthority.substring(atIdx + 1);
		int port = DEFAULT_PORT;
		String host;
		if (hostPort.startsWith("[")) {
			int closeBracket = hostPort.indexOf(']');
			if (closeBracket <= 1) {
				throw new IllegalArgumentException("Legacy SFTP URI has invalid bracketed host");
			}
			host = hostPort.substring(1, closeBracket);
			String remainder = hostPort.substring(closeBracket + 1);
			if (!remainder.isEmpty()) {
				if (!remainder.startsWith(":")) {
					throw new IllegalArgumentException("Legacy SFTP URI has invalid port separator");
				}
				port = parsePort(remainder.substring(1));
			}
		} else {
			String rawHost = hostPort;
			int portSepIdx = hostPort.lastIndexOf(':');
			if (portSepIdx >= 0) {
				port = parsePort(hostPort.substring(portSepIdx + 1));
				rawHost = hostPort.substring(0, portSepIdx);
				if (rawHost.indexOf(':') >= 0) {
					throw new IllegalArgumentException("Unencoded colon in legacy SFTP host");
				}
			}
			host = decodeUrlComponent(rawHost, "SFTP host");
		}

		Map<String, String> options = parseQueryOptions(rawQuery);
		return buildFullPath(host, port, rawLocalPath, username, password, options);
	}

	private static String decodeUrlComponent(String value, String fieldName)
			throws UnsupportedEncodingException {
		try {
			return URLDecoder.decode(value, UTF_8);
		} catch (IllegalArgumentException e) {
			throw new IllegalArgumentException("Invalid percent-encoding in " + fieldName);
		}
	}

	private static int parsePort(String portStr) {
		final int port;
		try {
			port = Integer.parseInt(portStr);
		} catch (NumberFormatException e) {
			throw new IllegalArgumentException("Invalid SFTP port");
		}
		if (port < 1 || port > 65535) {
			throw new IllegalArgumentException("SFTP port out of range: " + port);
		}
		return port;
	}

	private static void rejectControlChars(String value, String fieldName) {
		for (int i = 0; i < value.length(); i++) {
			char c = value.charAt(i);
			if (Character.isISOControl(c)) {
				throw new IllegalArgumentException(fieldName + " contains control characters");
			}
		}
	}

	private static void rejectInvalidHostChars(String host) {
		for (int i = 0; i < host.length(); i++) {
			char c = host.charAt(i);
			if (Character.isWhitespace(c) || Character.isSpaceChar(c)
					|| c == '/' || c == '?' || c == '#' || c == '@') {
				throw new IllegalArgumentException("SFTP host contains invalid characters");
			}
		}
	}
}
