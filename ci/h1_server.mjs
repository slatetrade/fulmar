// A server of Node for the interoperability job: h1_server.mjs <port>
import http from "node:http";
import zlib from "node:zlib";

const json = Buffer.from(JSON.stringify(Array.from({ length: 20000 }, (_, i) => ({ i, name: `row ${i}` }))));
const server = http.createServer((request, answer) => {
  const pieces = [];
  request.on("data", (piece) => pieces.push(piece));
  request.on("end", () => {
    const body = Buffer.concat(pieces);
    if (request.url === "/trailers") {
      answer.writeHead(200, { trailer: "x-count" });
      for (let at = 0; at < body.length; at += 1000) answer.write(body.subarray(at, at + 1000));
      answer.addTrailers({ "x-count": String(body.length) });
      return answer.end();
    }
    if (request.url === "/json") {
      answer.writeHead(200, { "content-type": "application/json" });
      return answer.end(json);
    }
    if (request.url === "/gzip") {
      answer.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip" });
      return answer.end(zlib.gzipSync(json));
    }
    answer.writeHead(200, { "content-length": body.length, "x-port": request.socket.remotePort });
    answer.end(body);
  });
});
server.keepAliveTimeout = 60000;
server.listen(Number(process.argv[2]), "127.0.0.1");
