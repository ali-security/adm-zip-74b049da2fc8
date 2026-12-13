"use strict";
const { expect } = require("chai");
const Zip = require("../adm-zip");
const pth = require("path");
const fs = require("fs");
const os = require("os");
const rimraf = require("rimraf");

describe("symlink extraction guard", () => {
    let base, outside, target, links;

    // create a symlink; returns false when the platform/user cannot (e.g. Windows without privileges)
    function trySymlink(linkTarget, linkPath, type) {
        try {
            fs.symlinkSync(linkTarget, linkPath, type);
        } catch (e) {
            return false;
        }
        links.push(linkPath);
        return true;
    }

    // a directory link; "junction" works on Windows without privileges and is ignored elsewhere
    function dirLink(context, name) {
        const linkPath = pth.join(target, name);
        if (!trySymlink(outside, linkPath, "junction")) context.skip();
        return linkPath;
    }

    function fileLink(context, name, linkTarget) {
        const linkPath = pth.join(target, name);
        if (!trySymlink(linkTarget, linkPath, "file")) context.skip();
        return linkPath;
    }

    function zipWith(entries) {
        const zip = new Zip();
        entries.forEach((e) => zip.addFile(e, e.endsWith("/") ? null : Buffer.from("pwned")));
        return new Zip(zip.toBuffer());
    }

    beforeEach(() => {
        links = [];
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        outside = pth.join(base, "outside");
        target = pth.join(base, "target");
        fs.mkdirSync(outside);
        fs.mkdirSync(target);
    });

    afterEach(() => {
        links.forEach((l) => {
            try {
                fs.unlinkSync(l);
            } catch (e) {
                try {
                    fs.rmdirSync(l);
                } catch (e2) {}
            }
        });
        try {
            rimraf.sync(base);
        } catch (e) {}
    });

    it("extractAllTo rejects writing a file through a directory symlink", function () {
        dirLink(this, "link");
        const zip = zipWith(["link/evil.txt"]);

        expect(() => zip.extractAllTo(target, true)).to.throw(/file in the way/i);
        expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
    });

    it("extractAllTo rejects creating a directory through a directory symlink", function () {
        dirLink(this, "link");
        const zip = zipWith(["link/sub/"]);

        expect(() => zip.extractAllTo(target, true)).to.throw(/file in the way/i);
        expect(fs.existsSync(pth.join(outside, "sub"))).to.be.false;
    });

    it("extractAllTo rejects overwriting a file symlink", function () {
        const victim = pth.join(outside, "victim.txt");
        fs.writeFileSync(victim, "original");
        fileLink(this, "file.txt", victim);
        const zip = zipWith(["file.txt"]);

        expect(() => zip.extractAllTo(target, true)).to.throw(/file in the way/i);
        expect(fs.readFileSync(victim, "utf8")).to.equal("original");
    });

    it("extractAllTo rejects writing through a dangling file symlink", function () {
        const victim = pth.join(outside, "created.txt");
        fileLink(this, "file.txt", victim);
        const zip = zipWith(["file.txt"]);

        expect(() => zip.extractAllTo(target, false)).to.throw(/file in the way/i);
        expect(fs.existsSync(victim)).to.be.false;
    });

    it("extractEntryTo rejects writing a file entry through a directory symlink", function () {
        dirLink(this, "link");
        const zip = zipWith(["link/evil.txt"]);

        expect(() => zip.extractEntryTo("link/evil.txt", target, true, true)).to.throw(/file in the way/i);
        expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
    });

    it("extractEntryTo rejects writing a folder entry's children through a directory symlink", function () {
        dirLink(this, "link");
        const zip = zipWith(["link/", "link/evil.txt"]);

        expect(() => zip.extractEntryTo("link/", target, true, true)).to.throw(/file in the way/i);
        expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
    });

    it("extractAllToAsync rejects writing a file through a directory symlink", function () {
        dirLink(this, "link");
        const zip = zipWith(["link/evil.txt"]);

        return zip.extractAllToAsync(target, true, false).then(
            () => {
                throw new Error("extraction through a symlink should have failed");
            },
            (err) => {
                expect(err.message).to.match(/file in the way/i);
                expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
            }
        );
    });

    it("extractAllToAsync rejects creating a directory through a directory symlink", function () {
        dirLink(this, "link");
        const zip = zipWith(["link/sub/"]);

        return zip.extractAllToAsync(target, true, false).then(
            () => {
                throw new Error("extraction through a symlink should have failed");
            },
            (err) => {
                expect(err.message).to.match(/unable to create folder/i);
                expect(fs.existsSync(pth.join(outside, "sub"))).to.be.false;
            }
        );
    });

    it("still extracts when the target folder itself is reached through a symlink", function () {
        const rootLink = pth.join(base, "rootlink");
        if (!trySymlink(target, rootLink, "junction")) this.skip();
        const zip = zipWith(["a/", "a/b.txt"]);

        zip.extractAllTo(rootLink, true);
        expect(fs.readFileSync(pth.join(target, "a", "b.txt"), "utf8")).to.equal("pwned");
    });

    it("still extracts normally when no symlink is in the way", () => {
        const zip = zipWith(["a/", "a/b.txt", "c.txt"]);

        zip.extractAllTo(target, true);
        expect(fs.readFileSync(pth.join(target, "a", "b.txt"), "utf8")).to.equal("pwned");
        expect(fs.readFileSync(pth.join(target, "c.txt"), "utf8")).to.equal("pwned");
    });
});
