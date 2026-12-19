/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.config;

import org.junit.Test;

import java.util.Arrays;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class PeerReservedTest {
    private static final String PUBLIC_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

    @Test
    public void reservedParsesAndRoundTripsToUserspaceAndAwgQuick() throws Exception {
        final Peer peer = Peer.parse(Arrays.asList(
                "PublicKey = " + PUBLIC_KEY,
                "Reserved = 060, 189, 175"
        ));

        assertEquals("60,189,175", peer.getReserved().orElseThrow());
        assertTrue(peer.toAwgUserspaceString().contains("reserved=60,189,175\n"));
        assertTrue(peer.toAwgQuickString().contains("Reserved = 60,189,175\n"));
    }

    @Test
    public void ordinaryPeerDoesNotAcquireReservedBytes() throws Exception {
        final Peer peer = Peer.parse(Arrays.asList(
                "PublicKey = " + PUBLIC_KEY
        ));

        assertTrue(!peer.getReserved().isPresent());
        assertTrue(!peer.toAwgUserspaceString().contains("reserved="));
        assertTrue(!peer.toAwgQuickString().contains("Reserved ="));
    }

    @Test
    public void allZeroReservedValueIsPreservedAsAnExplicitOptionalField() throws Exception {
        final Peer peer = Peer.parse(Arrays.asList(
                "PublicKey = " + PUBLIC_KEY,
                "Reserved = 0,0,0"
        ));

        assertEquals("0,0,0", peer.getReserved().orElseThrow());
        assertTrue(peer.toAwgUserspaceString().contains("reserved=0,0,0\\n"));
    }

    @Test
    public void reservedRejectsWrongNumberOfBytes() throws Exception {
        assertInvalid("1,2");
        assertInvalid("1,2,3,4");
    }

    @Test
    public void reservedRejectsOutOfRangeBytes() throws Exception {
        assertInvalid("1,2,256");
        assertInvalid("-1,2,3");
    }

    @Test
    public void reservedRejectsNonDecimalBytes() throws Exception {
        assertInvalid("1,xyz,3");
    }

    private static void assertInvalid(final String value) throws Exception {
        try {
            Peer.parse(Arrays.asList(
                    "PublicKey = " + PUBLIC_KEY,
                    "Reserved = " + value
            ));
            fail("Expected invalid Reserved value: " + value);
        } catch (final BadConfigException expected) {
            assertEquals(BadConfigException.Section.PEER, expected.getSection());
        }
    }
}
