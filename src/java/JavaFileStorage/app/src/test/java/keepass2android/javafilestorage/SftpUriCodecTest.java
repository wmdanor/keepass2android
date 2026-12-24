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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

public class SftpUriCodecTest {

	@Test
	public void roundTripsStandardUriWithOptions() throws Exception {
		Map<String, String> opts = new LinkedHashMap<>();
		opts.put("key", "vault:auto");
		opts.put("connectTimeout", "15");
		opts.put("kex", "+diffie-hellman-group14-sha256");

		String uri = SftpUriCodec.buildFullPath(
				"nas.example.com", 2222, "/vaults/my main.kdbx", "alice@domain", "p@ss:w/rd?", opts);

		assertTrue(uri.startsWith("sftp://"));
		assertFalse(uri.contains("my main"));

		SftpUriCodec.ParsedUri parsed = SftpUriCodec.parse(uri);
		assertEquals("nas.example.com", parsed.host);
		assertEquals(2222, parsed.port);
		assertEquals("/vaults/my main.kdbx", parsed.localPath);
		assertEquals("alice@domain", parsed.username);
		assertEquals("p@ss:w/rd?", parsed.password);
		assertEquals("vault:auto", parsed.options.get("key"));
		assertEquals("15", parsed.options.get("connectTimeout"));
		assertEquals("+diffie-hellman-group14-sha256", parsed.options.get("kex"));
	}

	@Test
	public void preventsOptionInjectionInLocalPathAndFilenames() throws Exception {
		String maliciousPath = "/vaults/db.kdbx?kex=diffie-hellman-group1-sha1&server_host_key=ssh-rsa&phrase=injected#frag";
		Map<String, String> opts = Collections.singletonMap("key", "vault:auto");

		String uri = SftpUriCodec.buildFullPath(
				"nas.local", 22, maliciousPath, "sync", null, opts);

		assertTrue(uri.contains("%3Fkex="));
		assertTrue(uri.contains("%23frag"));

		SftpUriCodec.ParsedUri parsed = SftpUriCodec.parse(uri);
		assertEquals(maliciousPath, parsed.localPath);
		assertNull(parsed.password);
		assertEquals(22, parsed.port);
		assertEquals(1, parsed.options.size());
		assertEquals("vault:auto", parsed.options.get("key"));
		assertNull(parsed.options.get("kex"));
		assertNull(parsed.options.get("server_host_key"));
		assertNull(parsed.options.get("phrase"));
	}

	@Test
	public void preservesPercentAndSpecialPathCharacters() throws Exception {
		String path = "/dir/100%25+vault [v2] café.kdbx";
		String uri = SftpUriCodec.buildFullPath("nas.local", 22, path, "user", null, Collections.emptyMap());

		SftpUriCodec.ParsedUri parsed = SftpUriCodec.parse(uri);
		assertEquals(path, parsed.localPath);
	}

	@Test
	public void supportsPercentEncodedAndBracketedIpv6Hosts() throws Exception {
		// Bug #2350 percent-encoded IPv6 built by buildFullPath
		String encodedUri = SftpUriCodec.buildFullPath(
				"2001:db8::1", 2222, "/vault.kdbx", "sync", null, Collections.singletonMap("key", "vault:auto"));
		SftpUriCodec.ParsedUri parsedEncoded = SftpUriCodec.parse(encodedUri);
		assertEquals("2001:db8::1", parsedEncoded.host);
		assertEquals(2222, parsedEncoded.port);
		assertEquals("/vault.kdbx", parsedEncoded.localPath);
		assertEquals("vault:auto", parsedEncoded.options.get("key"));

		// Default port percent-encoded IPv6
		String encodedDefaultPort = SftpUriCodec.buildFullPath("::1", 22, "/db.kdbx", "u", null, null);
		SftpUriCodec.ParsedUri parsedDefault = SftpUriCodec.parse(encodedDefaultPort);
		assertEquals("::1", parsedDefault.host);
		assertEquals(22, parsedDefault.port);

		// Standard RFC 3986 bracketed IPv6 without port and with port
		SftpUriCodec.ParsedUri bracketedNoPort = SftpUriCodec.parse("sftp://sync@[2001:db8::1]/vault.kdbx?key=vault%3Aauto");
		assertEquals("2001:db8::1", bracketedNoPort.host);
		assertEquals(22, bracketedNoPort.port);
		assertEquals("/vault.kdbx", bracketedNoPort.localPath);
		assertEquals("vault:auto", bracketedNoPort.options.get("key"));

		SftpUriCodec.ParsedUri bracketedWithPort = SftpUriCodec.parse("sftp://sync@[2001:db8::1]:2222/vault.kdbx");
		assertEquals("2001:db8::1", bracketedWithPort.host);
		assertEquals(2222, bracketedWithPort.port);
	}

	@Test
	public void rejectsUnencodedUnbracketedIpv6AndMalformedUris() {
		// Unbracketed unencoded IPv6 must not be silently misparsed as port 1
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://sync@2001:db8::1/vault.kdbx"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("https://sync@nas.local/vault.kdbx"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://nas.local/vault.kdbx"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://:pass@nas.local/vault.kdbx"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://sync@nas.local:0/vault.kdbx"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://sync@nas.local:70000/vault.kdbx"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://sync@nas.local/vault.kdbx#frag"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://sync@nas.local/my vault.kdbx"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse(""));
	}

	@Test
	public void rejectsControlCharactersAndInvalidHostDelimitersOnBuildAndParse() {
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.buildFullPath("nas.local", 22, "/vault\n.kdbx", "sync", null, null));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.buildFullPath("nas.local", 22, "/vault\0.kdbx", "sync", null, null));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.buildFullPath("nas.local/evil", 22, "/vault.kdbx", "sync", null, null));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.buildFullPath("nas.local?key=x", 22, "/vault.kdbx", "sync", null, null));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.buildFullPath("user@nas.local", 22, "/vault.kdbx", "sync", null, null));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.buildFullPath("nas.local", 22, "/vault.kdbx", "sync\r\n", null, null));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.buildFullPath("nas.local", 0, "/vault.kdbx", "sync", null, null));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.buildFullPath("nas.local", 22, "/vault.kdbx", "sync", null,
						Collections.singletonMap("kex", "weak\nval")));

		// Percent-encoded control characters or host delimiters on parse must also be rejected
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://sync@nas.local/vault%0A.kdbx"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://sync%0A@nas.local/vault.kdbx"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://sync:pw%00@nas.local/vault.kdbx"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://sync@nas.local%0Aevil/vault.kdbx"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://sync@nas.local%2Fevil/vault.kdbx"));
		assertThrows(IllegalArgumentException.class,
				() -> SftpUriCodec.parse("sftp://sync@nas.local/vault.kdbx?kex=foo%0Abar"));
	}

	@Test
	public void normalizesEmptyAndRelativePathsAndQueryOptions() throws Exception {
		String emptyPathUri = SftpUriCodec.buildFullPath("nas.local", 22, "", "sync", null, null);
		assertEquals("/", SftpUriCodec.parse(emptyPathUri).localPath);

		String relPathUri = SftpUriCodec.buildFullPath("nas.local", 22, "dir/vault.kdbx", "sync", null, null);
		assertEquals("/dir/vault.kdbx", SftpUriCodec.parse(relPathUri).localPath);

		SftpUriCodec.ParsedUri parsedOpts = SftpUriCodec.parse(
				"sftp://sync@nas.local/vault.kdbx?flag&key=a&key=vault%3Aauto&eq=x%3Dy=z");
		assertEquals("true", parsedOpts.options.get("flag"));
		assertEquals("vault:auto", parsedOpts.options.get("key"));
		assertEquals("x=y=z", parsedOpts.options.get("eq"));
	}
}
