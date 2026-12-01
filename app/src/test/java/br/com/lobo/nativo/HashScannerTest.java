package br.com.lobo.nativo;
import org.junit.Test;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import static org.junit.Assert.*;
public class HashScannerTest {
    @Test public void sha256KnownVector() throws Exception {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", HashScanner.sha256(new ByteArrayInputStream("abc".getBytes(StandardCharsets.UTF_8))));
    }
    @Test public void databaseMatch() {
        assertTrue(HashScanner.matches("224dde5d1f9fde6a239205b9c5e44f207f4a8abaf7df8a0e91c3231ef022064e"));
        assertFalse(HashScanner.matches("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    }
}
