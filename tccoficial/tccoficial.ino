#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h> // Biblioteca para o DNS
#include <LittleFS.h>
#include <ArduinoJson.h>
#include <mbedtls/sha256.h>

// --- CONFIGURE AQUI O ACCESS POINT ---
const char* ap_ssid = "LoginESP32"; // O nome da rede Wi-Fi que o ESP32 vai criar
const char* ap_password = "senhaesp32"; // A senha para se conectar a essa rede (mínimo 8 caracteres)
// ------------------------------------

WebServer server(80);
DNSServer dnsServer; // Objeto do servidor DNS

// Função para calcular o hash SHA-256 (permanece a mesma)
String calcularSHA256(String data) {
  uint8_t hash[32];
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, (const unsigned char*)data.c_str(), data.length());
  mbedtls_sha256_finish(&ctx, hash);
  mbedtls_sha256_free(&ctx);
  String hashStr = "";
  for (int i = 0; i < sizeof(hash); i++) {
    char hex[3];
    sprintf(hex, "%02x", hash[i]);
    hashStr += hex;
  }
  return hashStr;
}

// Função para criar o arquivo de usuários (permanece a mesma)
void criarArquivoDeUsuariosPadrao() {
  if (LittleFS.exists("/usuarios.json")) {
    Serial.println("Arquivo de usuários já existe.");
    return;
  }
  Serial.println("Criando arquivo de usuários padrão...");
  const char* usuarioPadrao = "admin";
  const char* senhaPadrao = "senha123";
  const char* salPadrao = "meu_sal_secreto_123";
  String dadosParaHash = String(senhaPadrao) + String(salPadrao);
  String hashCalculado = calcularSHA256(dadosParaHash);
  StaticJsonDocument<256> doc;
  JsonArray array = doc.to<JsonArray>();
  JsonObject usuario = array.createNestedObject();
  usuario["username"] = usuarioPadrao;
  usuario["salt"] = salPadrao;
  usuario["hash"] = hashCalculado;
  File file = LittleFS.open("/usuarios.json", "w");
  if (!file) {
    Serial.println("Falha ao criar arquivo!");
    return;
  }
  serializeJson(doc, file);
  file.close();
  Serial.println("Arquivo de usuários criado com sucesso.");
  Serial.println("Usuário: " + String(usuarioPadrao));
  Serial.println("Senha: " + String(senhaPadrao));
}

// Função para verificar o login (permanece a mesma)
bool verificarLogin(String username, String password) {
  File file = LittleFS.open("/usuarios.json", "r");
  if (!file) {
    Serial.println("Arquivo de usuários não encontrado para verificação.");
    return false;
  }
  StaticJsonDocument<512> doc;
  DeserializationError error = deserializeJson(doc, file);
  file.close();
  if (error) {
    Serial.println("Falha ao ler o arquivo JSON.");
    return false;
  }
  JsonArray array = doc.as<JsonArray>();
  for (JsonObject usuario : array) {
    if (String(usuario["username"]) == username) {
      String saltArmazenado = usuario["salt"];
      String hashArmazenado = usuario["hash"];
      String hashParaVerificar = calcularSHA256(password + saltArmazenado);
      if (hashParaVerificar == hashArmazenado) {
        return true;
      } else {
        return false;
      }
    }
  }
  return false;
}

// Função para servir a página HTML (permanece a mesma)
void handleRoot() {
  String html = R"rawliteral(
    <!DOCTYPE html>
    <html>
    <head><title>Login ESP32</title><meta name="viewport" content="width=device-width, initial-scale=1"></head>
    <body style="font-family: Arial, sans-serif; text-align: center; margin-top: 50px;">
      <h2>Página de Login Segura no ESP32 (Modo AP)</h2>
      <form action="/login" method="POST">
        <p><label for="username">Usuário:</label><input type="text" id="username" name="username"></p>
        <p><label for="password">Senha:</label><input type="password" id="password" name="password"></p>
        <p><input type="submit" value="Entrar"></p>
      </form>
    </body>
    </html>
  )rawliteral";
  server.send(200, "text/html", html);
}

// Função para processar o login (permanece a mesma)
void handleLogin() {
  if (!server.hasArg("username") || !server.hasArg("password") || server.arg("username") == NULL || server.arg("password") == NULL) {
    server.send(400, "text/plain", "Requisição inválida");
    return;
  }
  String username = server.arg("username");
  String password = server.arg("password");
  if (verificarLogin(username, password)) {
    server.send(200, "text/html", "<h1>Login realizado com sucesso!</h1><p>Bem-vindo, " + username + "!</p>");
  } else {
    server.send(401, "text/html", "<h1>Falha no Login</h1><p>Usuário ou senha inválidos.</p><a href='/'>Tentar novamente</a>");
  }
}

void setup() {
  Serial.begin(115200);
  delay(1000);

  if (!LittleFS.begin(true)) {
    Serial.println("Erro ao montar o LittleFS");
    return;
  }
  
  criarArquivoDeUsuariosPadrao();

  // --- INICIALIZAÇÃO DO MODO ACCESS POINT ---
  Serial.print("Configurando o Access Point...");
  // Inicia o modo Access Point com o SSID e a senha definidos
  WiFi.softAP(ap_ssid, ap_password);

  IPAddress apIP = WiFi.softAPIP();
  Serial.print("AP iniciado. Endereço IP: ");
  Serial.println(apIP);

  // Inicia o servidor DNS. O '*' faz com que qualquer requisição de domínio seja direcionada para o IP do AP
  dnsServer.start(53, "*", apIP);
  
  // Define as rotas do servidor (permanece o mesmo)
  server.on("/", HTTP_GET, handleRoot);
  // Redireciona qualquer outra página não encontrada para a raiz
  server.onNotFound([]() {
    server.sendHeader("Location", "/", true);
    server.send(302, "text/plain", "");
  });
  server.on("/login", HTTP_POST, handleLogin);

  server.begin();
}

void loop() {
  // Processa as requisições do servidor web e do DNS
  server.handleClient();
  dnsServer.processNextRequest();
}