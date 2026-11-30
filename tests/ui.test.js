module.exports = async ({ $, $$, click, type, test, assert }) => {
  await test("loads with empty state", async () => { assert.ok($("#report").hidden); assert.ok(!$("#empty").hidden); });
  await test("risky server sample -> critical, 7 rows, fixes shown", async () => {
    click($('[data-s="server"]'));
    assert.ok($("#lvl").textContent.includes("critical"));
    assert.strictEqual($$("#tbl tbody tr").length, 7);
    assert.ok($("#tbl").textContent.includes("Fix:"));
    assert.ok($("#score").textContent.startsWith("100"));
  });
  await test("web server sample -> low exposure", async () => {
    click($('[data-s="web"]'));
    assert.ok($("#lvl").textContent.includes("low"));
    assert.strictEqual($$("#tbl tbody tr").length, 3);
  });
  await test("all closed -> no open ports message", async () => {
    click($('[data-s="clean"]'));
    assert.ok($("#lvl").textContent.includes("no open ports"));
    assert.ok($("#tbl").textContent.includes("Nothing exposed"));
  });
  await test("invalid JSON -> friendly error, no crash", async () => {
    type($("#input"), "{not json"); click($("#run"));
    assert.ok($("#err").textContent.includes("not valid JSON"));
  });
  await test("JSON without open list -> clear error", async () => {
    type($("#input"), '{"target":"x"}'); click($("#run"));
    assert.ok($("#err").textContent.includes('"open"'));
  });
  await test("bad port number rejected", async () => {
    type($("#input"), '{"open":[{"port":99999}]}'); click($("#run"));
    assert.ok($("#err").textContent.includes("valid port"));
  });
  await test("empty input prompts user", async () => {
    type($("#input"), ""); click($("#run"));
    assert.ok($("#err").textContent.toLowerCase().includes("paste"));
  });
  await test("unknown port gets generic guidance", async () => {
    type($("#input"), '{"target":"h","open":[{"port":31337,"service":"unknown"}]}'); click($("#run"));
    assert.ok($("#tbl").textContent.includes("Unrecognised"));
  });
  await test("real tool output shape works (banner + note fields)", async () => {
    type($("#input"), JSON.stringify({target:"127.0.0.1",ip:"127.0.0.1",scanned:3,seconds:0.1,open:[{port:22,service:"ssh",banner:"SSH-2.0-X",note:""}]}));
    click($("#run"));
    assert.ok($("#tbl").textContent.includes("SSH-2.0-X"));
  });
  await test("HTML in banner is escaped", async () => {
    type($("#input"), JSON.stringify({open:[{port:80,service:"http",banner:"<img src=x onerror=alert(1)>"}]}));
    click($("#run"));
    assert.strictEqual($$("#tbl img").length, 0);
  });
};
