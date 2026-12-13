"use strict";

const { expect } = require("chai");
const zlib = require("zlib");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Utils = require("../util");

// Regression test for GHSA-c6fg-446q-cg94:
// the synchronous getData() path caps inflation at the entry's declared
// uncompressed size (zlib maxOutputLength), but the asynchronous getDataAsync()
// path streams through zlib.createInflateRaw(), which ignores maxOutputLength.
// A crafted archive declaring a tiny size could therefore be fully inflated
// (decompression bomb) through getDataAsync / readFileAsync / extractAllToAsync.
// A declared size of 0 must not disable the cap either.

const nodeMajor = +(process.versions ? process.versions.node : "").split(".")[0] || 0;

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single-entry DEFLATED zip holding `raw` (with a valid CRC) while
// declaring `declaredSize` uncompressed bytes in both headers.
function craftDeflated(entryName, raw, declaredSize) {
    const name = Buffer.from(entryName);
    const content = zlib.deflateRawSync(raw);
    const crc = Utils.crc32(raw);
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(8),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        content
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(8),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

const expectCapError = (data, err) => {
    expect(err, "async inflation must fail once output exceeds the declared size").to.be.an("error");
    expect(err.message).to.match(/exceeds the declared uncompressed size/);
    expect(data.length, "no inflated bytes may be handed back").to.equal(0);
};

describe("decompression bomb (async size cap) - GHSA-c6fg-446q-cg94", () => {
    // 8 MiB of zeros deflates to a few KB; the archive declares far less.
    const BOMB = Buffer.alloc(8 * 1024 * 1024);
    const DECLARED = 1024;

    it("getDataAsync rejects an entry that inflates past its declared size", (done) => {
        const zip = new Zip(craftDeflated("bomb.bin", BOMB, DECLARED));
        zip.getEntries()[0].getDataAsync((data, err) => {
            try {
                expectCapError(data, err);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("getDataAsync rejects a bomb that declares an uncompressed size of 0", (done) => {
        const zip = new Zip(craftDeflated("bomb.bin", BOMB, 0));
        zip.getEntries()[0].getDataAsync((data, err) => {
            try {
                expectCapError(data, err);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("readFileAsync surfaces the size-cap error", (done) => {
        const zip = new Zip(craftDeflated("bomb.bin", BOMB, DECLARED));
        zip.readFileAsync("bomb.bin", (data, err) => {
            try {
                expectCapError(data, err);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("extractAllToAsync fails and does not write the oversized entry", (done) => {
        const target = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-bomb-"));
        const zip = new Zip(craftDeflated("bomb.bin", BOMB, DECLARED));
        zip.extractAllToAsync(target, true, false, (err) => {
            try {
                expect(err).to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(fs.existsSync(pth.join(target, "bomb.bin"))).to.equal(false);
                done();
            } catch (e) {
                done(e);
            } finally {
                rimraf.sync(target);
            }
        });
    });

    it("getData rejects a bomb that declares an uncompressed size of 0", function () {
        // the synchronous cap relies on zlib's maxOutputLength, which the
        // inflater only passes on Node >= 15
        if (nodeMajor < 15) this.skip();
        const zip = new Zip(craftDeflated("bomb.bin", BOMB, 0));
        expect(() => zip.getEntries()[0].getData()).to.throw();
    });

    it("still reads a legitimate DEFLATED entry asynchronously", (done) => {
        const zip = new Zip();
        const payload = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", payload);
        const entry = new Zip(zip.toBuffer()).getEntry("d.txt");
        expect(entry.header.method).to.equal(8);
        expect(entry.header.size).to.equal(payload.length);
        entry.getDataAsync((data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(payload)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("still reads an empty DEFLATED entry that declares size 0", (done) => {
        const zip = new Zip(craftDeflated("empty.txt", Buffer.alloc(0), 0));
        const entry = zip.getEntries()[0];
        expect(entry.getData().length).to.equal(0);
        entry.getDataAsync((data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});
