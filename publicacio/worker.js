// Porta d'entrada de la web. Totes les peticions passen per aquí.
// Només se serveix contingut si Cloudflare Access ha identificat la persona.
// Si Access no està configurat, la web queda tancada per a tothom.

const NO_CACHE = "private, no-store";
let claus = { equip: "", fins: 0, jwks: [] };

function deBase64url(text) {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}
const llegeixJson = (text) => JSON.parse(new TextDecoder().decode(deBase64url(text)));

async function clausPubliques(equip) {
  if (claus.equip !== equip || Date.now() > claus.fins) {
    const resposta = await fetch(`https://${equip}/cdn-cgi/access/certs`);
    if (!resposta.ok) throw new Error("No s'han pogut llegir les claus d'Access");
    const { keys } = await resposta.json();
    claus = { equip, fins: Date.now() + 10 * 60 * 1000, jwks: keys };
  }
  return claus.jwks;
}

export async function autoritzat(request, env) {
  const equip = env.ACCESS_EQUIP;
  const aud = env.ACCESS_AUD;
  const token = request.headers.get("cf-access-jwt-assertion");
  if (!equip || !aud || !token) return false;
  try {
    const [cap, cos, signatura] = token.split(".");
    const { alg, kid } = llegeixJson(cap);
    if (alg !== "RS256") return false;
    const jwk = (await clausPubliques(equip)).find((k) => k.kid === kid);
    if (!jwk) return false;
    const algorisme = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
    const clau = await crypto.subtle.importKey("jwk", jwk, algorisme, false, ["verify"]);
    const dades = new TextEncoder().encode(`${cap}.${cos}`);
    if (!(await crypto.subtle.verify(algorisme, clau, deBase64url(signatura), dades))) return false;
    const info = llegeixJson(cos);
    const ara = Date.now() / 1000;
    return (
      info.iss === `https://${equip}` &&
      [].concat(info.aud).includes(aud) &&
      info.exp > ara &&
      !(info.nbf > ara + 60)
    );
  } catch {
    return false;
  }
}

// Safari només reprodueix vídeos si el servidor sap enviar-ne trossos (206).
async function ambTrossos(request, resposta, capcaleres) {
  const demanat = /^bytes=(\d*)-(\d*)$/.exec(request.headers.get("range") ?? "");
  if (!demanat || (demanat[1] === "" && demanat[2] === "")) {
    return new Response(resposta.body, { status: 200, headers: capcaleres });
  }
  const contingut = await resposta.arrayBuffer();
  const mida = contingut.byteLength;
  let inici, final;
  if (demanat[1] === "") {
    inici = Math.max(mida - Number(demanat[2]), 0);
    final = mida - 1;
  } else {
    inici = Number(demanat[1]);
    final = demanat[2] === "" ? mida - 1 : Math.min(Number(demanat[2]), mida - 1);
  }
  if (inici >= mida || final < inici) {
    capcaleres.set("content-range", `bytes */${mida}`);
    return new Response(null, { status: 416, headers: capcaleres });
  }
  capcaleres.set("content-range", `bytes ${inici}-${final}/${mida}`);
  capcaleres.set("content-length", String(final - inici + 1));
  return new Response(contingut.slice(inici, final + 1), { status: 206, headers: capcaleres });
}

export default {
  async fetch(request, env) {
    if (!(await autoritzat(request, env))) {
      return new Response("Aquesta web és privada.", {
        status: 403,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": NO_CACHE, "x-robots-tag": "noindex, nofollow" },
      });
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response(null, { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const adreca = new URL(request.url);
    if (adreca.pathname.endsWith("/")) adreca.pathname += "index.html";
    const resposta = await env.ASSETS.fetch(new Request(adreca, { method: request.method }));
    const capcaleres = new Headers(resposta.headers);
    capcaleres.set("cache-control", NO_CACHE);
    capcaleres.set("x-robots-tag", "noindex, nofollow");
    if (resposta.status === 200 && request.method === "GET" && /\.(mp4|pdf)$/i.test(adreca.pathname)) {
      capcaleres.set("accept-ranges", "bytes");
      return ambTrossos(request, resposta, capcaleres);
    }
    return new Response(resposta.body, { status: resposta.status, headers: capcaleres });
  },
};
