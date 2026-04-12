#include <LiquidCrystal.h>
#include <WiFi.h>
#include <DHT.h>
#include <esp_wifi.h> 

// --- CONFIGURACIÓN DHT22 ---
#define DHTPIN 32     
#define DHTTYPE DHT22 
DHT dht(DHTPIN, DHTTYPE);

// --- DEFINICIÓN DE PINES LCD ---
const int RS_COMUN = 19;
const int D4_COMUN = 14;
const int D5_COMUN = 27;
const int D6_COMUN = 26;
const int D7_COMUN = 25;
const int E_PANTALLA1 = 13;
const int E_PANTALLA2 = 18;

// --- BOTONES ---
const int BTN_ARRIBA = 4;
const int BTN_ABAJO = 16;
const int BTN_SELECT = 23;

// --- OBJETOS LCD ---
LiquidCrystal lcdMenu(RS_COMUN, E_PANTALLA1, D4_COMUN, D5_COMUN, D6_COMUN, D7_COMUN);
LiquidCrystal lcdDatos(RS_COMUN, E_PANTALLA2, D4_COMUN, D5_COMUN, D6_COMUN, D7_COMUN);

// --- ESTRUCTURA DE MENÚS ---
// nuevos cambios
const char* menuPrincipal[] = {
  "Inicio",           
  "Metricas Sistema", 
  "Redes WIFI",       // NUEVO: Solo Scanner/Info
  "Repetidor WIFI",   // Funcionalidad Repetidor
  "Ruido Sniffer"    
};
const int tamanoMenuPrincipal = 5; 

const char* menuMetricas[] = {
  "< Regresar",       
  "Monitor RAM",      
  "Memoria Flash",    
  "Info CPU / Amb",
  "Tiempo Activo"   
};
const int tamanoMenuMetricas = 5;

// Menú Repetidor
const char* menuRepetidor[] = {
  "Cancelar REP",     
  "Disp. Conectados",
  "Filtro Trafico"    
};
const int tamanoMenuRepetidor = 3;

// Menú Filtros Repetidor
const char* menuFiltros[] = {
  "< Volver",
  "Ver TODO",
  "Solo DATA",
  "Solo MGMT",
  "Solo CTRL"
};
const int tamanoMenuFiltros = 5;

// Menú Ruido Sniffer
const char* menuRuido[] = {
  "< Volver",
  "Iniciar: TODO",
  "Iniciar: DATA",
  "Iniciar: MGMT",
  "Iniciar: CTRL"
};
const int tamanoMenuRuido = 5;

// Variables de Navegación Global
// Niveles: 0=Princ, 1=Metr, 2=RedesWifi(Lista), 3=Repetidor(Menu), 4=Clientes, 5=Filtros, 6=Ruido, 7=Repetidor(ListaWifi)
int nivelActual = 0;      
int cursorPrincipal = 0;  
int cursorMetricas = 0;   
int cursorWifi = 0;       // Para el menú "Redes WIFI"
int cursorRepetidorList = 0; // Para seleccionar red a repetir
int cursorRepetidor = 0; 
int cursorClientes = 0;
int cursorFiltros = 0;
int cursorRuido = 0; 

// Variables Wi-Fi Scanner
int nRedesEncontradas = 0;
int redSeleccionadaIndex = -1;
int paginaWifi = 0;            
unsigned long ultimoCambioPaginaWifi = 0;

// Variables Repetidor y Sniffer
bool repetidorActivo = false;
bool ruidoActivo = false; 
String nombreRedRepetida = "";
int clientesConectados = 0;
wifi_sta_list_t wifi_sta_list; 

// Contadores para estadísticas de ruido
unsigned long paquetesCapturados = 0;

// Filtros de Sniffer
enum FilterType { FILTER_ALL, FILTER_DATA, FILTER_MGMT, FILTER_CTRL };
FilterType filtroActual = FILTER_ALL;

// Estado Pantalla 2
// 0=Inicio, 1-4=Metricas, 10=Detalle Red (Menu Redes WIFI), 11=Detalle Red (Menu Repetidor), 20=Estado Rep, 21=Cliente
int modoVisualizacion = 0; 
int clienteSeleccionadoIndex = -1;

// Control de tiempo y Botones
unsigned long ultimoTiempoRebote = 0;
unsigned long ultimaActualizacionDatos = 0;
unsigned long ultimaLecturaDHT = 0;
float cacheHum = 0; float cacheTemp = 0;

// Lógica pulsación larga
unsigned long tiempoInicioPulsacion = 0;
bool botonSelectPresionado = false;
bool accionPulsacionLargaEjecutada = false;

// Notificaciones
unsigned long tiempoNotificacion = 0;
bool mostrandoNotificacion = false;

// --- ESTRUCTURAS PARA SNIFFER ---
typedef struct {
  int16_t fctl;
  int16_t duration;
  uint8_t da[6];
  uint8_t sa[6];
  uint8_t bssid[6];
  int16_t seqctl;
} __attribute__((packed)) wifi_frame_head_t;

// Helper
bool esClienteConectado(const uint8_t* mac) {
  for (int i = 0; i < wifi_sta_list.num; i++) {
    if (memcmp(mac, wifi_sta_list.sta[i].mac, 6) == 0) return true; 
  }
  return false;
}

// Callback Sniffer
void IRAM_ATTR wifi_sniffer_packet_handler(void* buf, wifi_promiscuous_pkt_type_t type) {
  const wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
  const wifi_frame_head_t *head = (wifi_frame_head_t*)pkt->payload;

  String typeStr = "UNK";
  bool pasarFiltroTipo = false;

  if (type == WIFI_PKT_MGMT) {
    typeStr = "MGMT";
    if (filtroActual == FILTER_ALL || filtroActual == FILTER_MGMT) pasarFiltroTipo = true;
  }
  else if (type == WIFI_PKT_DATA) {
    typeStr = "DATA";
    if (filtroActual == FILTER_ALL || filtroActual == FILTER_DATA) pasarFiltroTipo = true;
  }
  else if (type == WIFI_PKT_CTRL) {
    typeStr = "CTRL";
    if (filtroActual == FILTER_ALL || filtroActual == FILTER_CTRL) pasarFiltroTipo = true;
  }
  
  if (!pasarFiltroTipo) return;

  if (!ruidoActivo) {
      bool esOrigenCliente = esClienteConectado(head->sa);
      bool esDestinoCliente = esClienteConectado(head->da);
      if (!esOrigenCliente && !esDestinoCliente) return; 
  }
  
  paquetesCapturados++;

  char saStr[18], daStr[18];
  snprintf(saStr, sizeof(saStr), "%02X:%02X:%02X:%02X:%02X:%02X", 
           head->sa[0], head->sa[1], head->sa[2], head->sa[3], head->sa[4], head->sa[5]);
  snprintf(daStr, sizeof(daStr), "%02X:%02X:%02X:%02X:%02X:%02X", 
           head->da[0], head->da[1], head->da[2], head->da[3], head->da[4], head->da[5]);

  String extra = "";
  if (!ruidoActivo) { 
      if (esClienteConectado(head->sa)) extra = " [TX>>] ";
      else if (esClienteConectado(head->da)) extra = " [<<RX] ";
  } else {
      extra = " -> ";
  }

  Serial.print("["); Serial.print(typeStr); Serial.print("] ");
  Serial.print("RSSI:"); Serial.print(pkt->rx_ctrl.rssi); Serial.print(" | ");
  Serial.print(saStr); Serial.print(extra); Serial.println(daStr);
}

// Eventos WiFi
void WiFiEvent(WiFiEvent_t event) {
    switch(event) {
        case ARDUINO_EVENT_WIFI_AP_STACONNECTED:
            Serial.println(">>> EVENTO: Nuevo Dispositivo CONECTADO al Repetidor <<<");
            esp_wifi_ap_get_sta_list(&wifi_sta_list);
            break;
        case ARDUINO_EVENT_WIFI_AP_STADISCONNECTED:
            Serial.println(">>> EVENTO: Dispositivo DESCONECTADO del Repetidor <<<");
            esp_wifi_ap_get_sta_list(&wifi_sta_list);
            break;
        case ARDUINO_EVENT_WIFI_STA_CONNECTED:
            Serial.println(">>> EVENTO: ESP32 Conectado al Router Original <<<");
            break;
        case ARDUINO_EVENT_WIFI_STA_DISCONNECTED:
             Serial.println(">>> EVENTO: ESP32 Desconectado del Router Original <<<");
             break;
        case ARDUINO_EVENT_WIFI_STA_GOT_IP:
             Serial.print(">>> EVENTO: IP Obtenida: ");
             Serial.println(WiFi.localIP());
             break;
        default: break;
    }
}

void setup() {
  Serial.begin(115200);
  dht.begin();
  
  WiFi.onEvent(WiFiEvent);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  pinMode(BTN_ARRIBA, INPUT_PULLUP);
  pinMode(BTN_ABAJO, INPUT_PULLUP);
  pinMode(BTN_SELECT, INPUT_PULLUP);

  lcdMenu.begin(16, 2);
  lcdDatos.begin(16, 2);

  lcdMenu.print("Iniciando...");
  lcdDatos.print("Javis");
  delay(1000);

  actualizarMenu();
  actualizarDatos();
}

void loop() {
  if (mostrandoNotificacion) {
    if (millis() - tiempoNotificacion > 2000) { 
      mostrandoNotificacion = false;
      actualizarDatos(); 
    }
  }

  bool arriba = (digitalRead(BTN_ARRIBA) == LOW);
  bool abajo = (digitalRead(BTN_ABAJO) == LOW);
  bool select = (digitalRead(BTN_SELECT) == LOW); 

  if (select) {
    if (!botonSelectPresionado) {
      botonSelectPresionado = true;
      tiempoInicioPulsacion = millis();
      accionPulsacionLargaEjecutada = false;
    } else {
      if (!accionPulsacionLargaEjecutada && (millis() - tiempoInicioPulsacion > 3000)) {
        accionPulsacionLargaEjecutada = true;
        ejecutarAccionLarga();
      }
    }
  } else {
    if (botonSelectPresionado) {
      if (!accionPulsacionLargaEjecutada && (millis() - ultimoTiempoRebote > 200)) {
        manejarSeleccionCorta();
        ultimoTiempoRebote = millis();
      }
      botonSelectPresionado = false;
    }
  }

  if ((millis() - ultimoTiempoRebote > 200) && !select) { 
    if (arriba) { navegar(-1); actualizarMenu(); ultimoTiempoRebote = millis(); }
    if (abajo)  { navegar(1);  actualizarMenu(); ultimoTiempoRebote = millis(); }
  }

  if (millis() - ultimaLecturaDHT > 2000) {
    leerSensor();
    if (repetidorActivo) leerClientesAP(); 
  }

  if (!mostrandoNotificacion && (millis() - ultimaActualizacionDatos > 500)) {
    actualizarDatos();
    ultimaActualizacionDatos = millis();
  }
}

void ejecutarAccionLarga() {
  // Solo funciona en el menú de selección de red para Repetidor (Nivel 7)
  if (nivelActual == 7 && cursorRepetidorList > 0) {
    wifi_auth_mode_t enc = WiFi.encryptionType(redSeleccionadaIndex);
    if (enc != WIFI_AUTH_OPEN) {
      mostrarNotificacion("Error:", "Red Protegida!");
      return;
    }

    String ssidOriginal = WiFi.SSID(redSeleccionadaIndex);
    nombreRedRepetida = ssidOriginal + "-CLON"; 
    
    lcdMenu.clear(); lcdMenu.print("Conectando...");
    lcdDatos.clear(); lcdDatos.print(ssidOriginal);
    
    WiFi.softAPdisconnect(true);
    WiFi.disconnect();
    WiFi.mode(WIFI_AP_STA); 
    WiFi.begin(ssidOriginal.c_str());
    
    int intentos = 0;
    while (WiFi.status() != WL_CONNECTED && intentos < 20) {
      delay(500);
      lcdDatos.setCursor(0,1); lcdDatos.print("."); 
      for(int i=0; i<intentos; i++) lcdDatos.print(".");
      intentos++;
    }

    if (WiFi.status() != WL_CONNECTED) {
      mostrarNotificacion("Error:", "No se conecto!");
      WiFi.mode(WIFI_STA); 
      return;
    }

    WiFi.softAP(nombreRedRepetida.c_str()); 
    
    repetidorActivo = true;
    ruidoActivo = false; 
    filtroActual = FILTER_ALL;
    clientesConectados = 0; 

    Serial.println("\n--- MODO REPETIDOR ACTIVO ---");
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_promiscuous_rx_cb(&wifi_sniffer_packet_handler);
    
    nivelActual = 3; cursorRepetidor = 0; modoVisualizacion = 20; 
    actualizarMenu(); actualizarDatos();
  }
}

void navegar(int dir) {
  if (nivelActual == 0) cursorPrincipal = constrain(cursorPrincipal + dir, 0, tamanoMenuPrincipal - 1);
  else if (nivelActual == 1) cursorMetricas = constrain(cursorMetricas + dir, 0, tamanoMenuMetricas - 1);
  else if (nivelActual == 2) cursorWifi = constrain(cursorWifi + dir, 0, nRedesEncontradas); // Redes WIFI
  else if (nivelActual == 3) cursorRepetidor = constrain(cursorRepetidor + dir, 0, tamanoMenuRepetidor - 1);
  else if (nivelActual == 4) {
    int maxC = (clientesConectados == 0) ? 0 : clientesConectados;
    cursorClientes = constrain(cursorClientes + dir, 0, maxC);
  }
  else if (nivelActual == 5) cursorFiltros = constrain(cursorFiltros + dir, 0, tamanoMenuFiltros - 1);
  else if (nivelActual == 6) cursorRuido = constrain(cursorRuido + dir, 0, tamanoMenuRuido - 1); 
  else if (nivelActual == 7) cursorRepetidorList = constrain(cursorRepetidorList + dir, 0, nRedesEncontradas); // Lista para Repetidor
}

void manejarSeleccionCorta() {
  // NIVEL 0: PRINCIPAL
  if (nivelActual == 0) {
    if (cursorPrincipal == 0) { modoVisualizacion = 0; lcdDatos.clear(); actualizarDatos(); } 
    else if (cursorPrincipal == 1) { nivelActual = 1; cursorMetricas = 0; actualizarMenu(); }
    else if (cursorPrincipal == 2) { // Redes WIFI (Scanner)
      lcdMenu.clear(); lcdMenu.print("Escaneando...");
      WiFi.mode(WIFI_STA);
      nRedesEncontradas = WiFi.scanNetworks();
      nivelActual = 2; cursorWifi = 0; actualizarMenu();
    }
    else if (cursorPrincipal == 3) { // Repetidor WIFI (Setup)
      lcdMenu.clear(); lcdMenu.print("Escaneando...");
      WiFi.mode(WIFI_STA);
      nRedesEncontradas = WiFi.scanNetworks();
      nivelActual = 7; cursorRepetidorList = 0; actualizarMenu(); // Nivel 7 para lista repetidor
    }
    else if (cursorPrincipal == 4) { // Ruido Sniffer
      nivelActual = 6; cursorRuido = 0; actualizarMenu(); 
    }
  } 
  // NIVEL 1: METRICAS
  else if (nivelActual == 1) {
    if (cursorMetricas == 0) { nivelActual = 0; actualizarMenu(); } 
    else { modoVisualizacion = cursorMetricas; lcdDatos.clear(); actualizarDatos(); }
  }
  // NIVEL 2: REDES WIFI (SCANNER)
  else if (nivelActual == 2) {
    if (cursorWifi == 0) { nivelActual = 0; WiFi.scanDelete(); actualizarMenu(); } 
    else {
      redSeleccionadaIndex = cursorWifi - 1;
      modoVisualizacion = 10; // Visualización especial Redes WIFI
      paginaWifi = 0; 
      lcdDatos.clear(); actualizarDatos();
    }
  }
  // NIVEL 7: LISTA PARA REPETIDOR
  else if (nivelActual == 7) {
    if (cursorRepetidorList == 0) { nivelActual = 0; WiFi.scanDelete(); actualizarMenu(); }
    else {
      redSeleccionadaIndex = cursorRepetidorList - 1;
      modoVisualizacion = 11; // Visualización previa Repetidor
      paginaWifi = 0;
      lcdDatos.clear(); actualizarDatos();
    }
  }
  // NIVEL 3: MENU REPETIDOR ACTIVO
  else if (nivelActual == 3) { 
    if (cursorRepetidor == 0) { // Cancelar
      esp_wifi_set_promiscuous(false);
      repetidorActivo = false;
      WiFi.softAPdisconnect(true);
      WiFi.disconnect(); 
      WiFi.mode(WIFI_STA);
      nivelActual = 0; modoVisualizacion = 0;
      actualizarMenu(); actualizarDatos();
    }
    else if (cursorRepetidor == 1) { leerClientesAP(); nivelActual = 4; cursorClientes = 0; actualizarMenu(); }
    else if (cursorRepetidor == 2) { nivelActual = 5; cursorFiltros = 0; actualizarMenu(); }
  }
  // ... Niveles 4, 5, 6 iguales ...
  else if (nivelActual == 4) {
    if (cursorClientes == 0) { nivelActual = 3; actualizarMenu(); } 
    else { clienteSeleccionadoIndex = cursorClientes - 1; modoVisualizacion = 21; lcdDatos.clear(); actualizarDatos(); }
  }
  else if (nivelActual == 5) {
    if (cursorFiltros == 0) { nivelActual = 3; actualizarMenu(); } 
    else {
      if (cursorFiltros == 1) filtroActual = FILTER_ALL;
      if (cursorFiltros == 2) filtroActual = FILTER_DATA;
      if (cursorFiltros == 3) filtroActual = FILTER_MGMT;
      if (cursorFiltros == 4) filtroActual = FILTER_CTRL;
      mostrarNotificacion("Filtro:", "Aplicado!");
      nivelActual = 3; actualizarMenu();
    }
  }
  else if (nivelActual == 6) { // Ruido Setup
    if (cursorRuido == 0) { nivelActual = 0; actualizarMenu(); } 
    else {
      if (cursorRuido == 1) filtroActual = FILTER_ALL;
      if (cursorRuido == 2) filtroActual = FILTER_DATA;
      if (cursorRuido == 3) filtroActual = FILTER_MGMT;
      if (cursorRuido == 4) filtroActual = FILTER_CTRL;
      
      WiFi.disconnect();
      WiFi.mode(WIFI_STA); 
      esp_wifi_set_promiscuous(true);
      esp_wifi_set_promiscuous_rx_cb(&wifi_sniffer_packet_handler);
      
      ruidoActivo = true;
      paquetesCapturados = 0;
      
      Serial.println("\n--- RUIDO SNIFFER INICIADO ---");
      modoVisualizacion = 30; 
      lcdDatos.clear(); actualizarDatos();
      mostrarNotificacion("Sniffer:", "ACTIVADO!");
    }
  }
}

// --- UTILS ---
void leerSensor() {
  float h = dht.readHumidity(); float t = dht.readTemperature();
  if (!isnan(h) && !isnan(t)) { cacheHum = h; cacheTemp = t; }
  ultimaLecturaDHT = millis();
}
void leerClientesAP() {
  esp_wifi_ap_get_sta_list(&wifi_sta_list);
  clientesConectados = wifi_sta_list.num;
}
void mostrarNotificacion(String l1, String l2) {
  mostrandoNotificacion = true; tiempoNotificacion = millis();
  lcdDatos.clear(); lcdDatos.setCursor(0,0); lcdDatos.print(l1); lcdDatos.setCursor(0,1); lcdDatos.print(l2);
}

// --- UI MENU ---
void actualizarMenu() {
  lcdMenu.clear();
  String l0, l1;
  if (nivelActual == 0) { l0 = obtenerTexto(menuPrincipal, cursorPrincipal, tamanoMenuPrincipal, 0); l1 = obtenerTexto(menuPrincipal, cursorPrincipal, tamanoMenuPrincipal, 1); }
  else if (nivelActual == 1) { l0 = obtenerTexto(menuMetricas, cursorMetricas, tamanoMenuMetricas, 0); l1 = obtenerTexto(menuMetricas, cursorMetricas, tamanoMenuMetricas, 1); }
  else if (nivelActual == 2) { l0 = obtenerTextoWifi(cursorWifi, 0); l1 = obtenerTextoWifi(cursorWifi, 1); }
  else if (nivelActual == 3) { l0 = obtenerTexto(menuRepetidor, cursorRepetidor, tamanoMenuRepetidor, 0); l1 = obtenerTexto(menuRepetidor, cursorRepetidor, tamanoMenuRepetidor, 1); }
  else if (nivelActual == 4) { l0 = obtenerTextoClientes(cursorClientes, 0); l1 = obtenerTextoClientes(cursorClientes, 1); }
  else if (nivelActual == 5) { l0 = obtenerTexto(menuFiltros, cursorFiltros, tamanoMenuFiltros, 0); l1 = obtenerTexto(menuFiltros, cursorFiltros, tamanoMenuFiltros, 1); }
  else if (nivelActual == 6) { l0 = obtenerTexto(menuRuido, cursorRuido, tamanoMenuRuido, 0); l1 = obtenerTexto(menuRuido, cursorRuido, tamanoMenuRuido, 1); }
  else if (nivelActual == 7) { l0 = obtenerTextoWifi(cursorRepetidorList, 0); l1 = obtenerTextoWifi(cursorRepetidorList, 1); } // Lista Repetidor

  lcdMenu.setCursor(0, 0); lcdMenu.print(l0);
  lcdMenu.setCursor(0, 1); lcdMenu.print(l1);
}

String obtenerTexto(const char* lista[], int cursor, int total, int offset) {
  int pLinea = cursor - 1; if (pLinea < 0) pLinea = 0; if (pLinea > total - 2) pLinea = total - 2;
  int idx = pLinea + offset; if (idx >= total) return "                ";
  return (idx == cursor ? ">" : " ") + String(lista[idx]);
}
String obtenerTextoWifi(int cursor, int offset) {
  int total = nRedesEncontradas + 1; int pLinea = cursor - 1; if (pLinea < 0) pLinea = 0; if (pLinea > total - 2) pLinea = total - 2;
  int idx = pLinea + offset; if (idx == 0) return (idx==cursor?">":" ") + String("< Regresar");
  if (idx <= nRedesEncontradas) { String ssid = WiFi.SSID(idx-1); return (idx==cursor?">":" ") + ssid.substring(0,14); }
  return "";
}
String obtenerTextoClientes(int cursor, int offset) {
  int total = clientesConectados + 1; int pLinea = cursor - 1; if (pLinea < 0) pLinea = 0; if (pLinea > total - 2) pLinea = total - 2;
  int idx = pLinea + offset; if (idx == 0) return (idx==cursor?">":" ") + String("< Regresar");
  if (idx <= clientesConectados) { wifi_sta_info_t station = wifi_sta_list.sta[idx-1]; char macStr[18]; sprintf(macStr, "%02X:%02X:%02X", station.mac[0], station.mac[1], station.mac[2]); return (idx==cursor?">":" ") + String("Cli:") + String(macStr); }
  return "";
}

// --- UI DATOS ---
void actualizarDatos() {
  if (mostrandoNotificacion) return;

  switch (modoVisualizacion) {
    case 0: // Inicio
      lcdDatos.setCursor(0, 0); lcdDatos.print("   BIENVENIDO   "); lcdDatos.setCursor(0, 1); lcdDatos.print("Jarvis, Listo    "); break;
    
    // --- 2.1 RAM ---
    case 1: 
      { float t = ESP.getHeapSize()/1024.0; float l = ESP.getFreeHeap()/1024.0; int p = ((t-l)/t)*100;
        lcdDatos.setCursor(0,0); lcdDatos.print((int)(t-l)); lcdDatos.print("/"); lcdDatos.print((int)t); lcdDatos.print("KB ("); lcdDatos.print(p); lcdDatos.print("%)");
        lcdDatos.setCursor(0,1); lcdDatos.print("Disp: "); lcdDatos.print((int)l); lcdDatos.print(" KB    "); } break;
    
    // --- 2.2 MEMORIA (FLASH) ---
    case 2: 
      { float t = ESP.getFlashChipSize()/1024.0; float u = ESP.getSketchSize()/1024.0; int p = (u/t)*100;
        lcdDatos.setCursor(0,0); lcdDatos.print((int)u); lcdDatos.print("/"); lcdDatos.print((int)t); lcdDatos.print("KB ("); lcdDatos.print(p); lcdDatos.print("%)");
        lcdDatos.setCursor(0,1); lcdDatos.print("Disp: "); lcdDatos.print((int)(t-u)); lcdDatos.print(" KB    "); } break;
    
    // --- 2.3 CPU ---
    case 3: 
       lcdDatos.setCursor(0,0); lcdDatos.print(ESP.getCpuFreqMHz()); lcdDatos.print(" MHz           ");
       lcdDatos.setCursor(0,1); lcdDatos.print("Temp:"); lcdDatos.print((int)cacheTemp); lcdDatos.print("C|Hum:"); lcdDatos.print((int)cacheHum); lcdDatos.print("%"); break;
    
    // --- 2.4 UPTIME ---
    case 4: 
       lcdDatos.setCursor(0,0); lcdDatos.print("Tiempo Activo:  ");
       // Formato HH:MM:SS
       { unsigned long s = millis()/1000; int h=s/3600; int m=(s%3600)/60; int sc=s%60;
         lcdDatos.setCursor(0,1); 
         if(h<10) lcdDatos.print("0"); lcdDatos.print(h); lcdDatos.print(":"); 
         if(m<10) lcdDatos.print("0"); lcdDatos.print(m); lcdDatos.print(":");
         if(sc<10) lcdDatos.print("0"); lcdDatos.print(sc); lcdDatos.print("        "); } break;

    // --- 10: DETALLE RED WIFI (Menu "Redes WIFI") ---
    case 10: 
      { if (redSeleccionadaIndex >= 0) {
            if (millis() - ultimoCambioPaginaWifi > 3000) { paginaWifi++; if(paginaWifi>1) paginaWifi=0; ultimoCambioPaginaWifi=millis(); lcdDatos.clear(); }
            
            if (paginaWifi == 0) { // Transición 1
               String bssid = WiFi.BSSIDstr(redSeleccionadaIndex); bssid.replace(":","");
               long rssi = WiFi.RSSI(redSeleccionadaIndex);
               String calidad = (rssi >= -60) ? "Excel." : (rssi >= -75 ? "Buena" : "Mala");
               lcdDatos.setCursor(0,0); lcdDatos.print(bssid); 
               lcdDatos.setCursor(0,1); lcdDatos.print(rssi); lcdDatos.print("dBm | "); lcdDatos.print(calidad);
            } else { // Transición 2
               wifi_auth_mode_t enc = WiFi.encryptionType(redSeleccionadaIndex);
               String sec = (enc==WIFI_AUTH_OPEN)?"Open":(enc==WIFI_AUTH_WPA2_PSK)?"WPA2":"Sec";
               lcdDatos.setCursor(0,0); lcdDatos.print("Seg: "); lcdDatos.print(sec);
               lcdDatos.setCursor(0,1); lcdDatos.print("Canal: "); lcdDatos.print(WiFi.channel(redSeleccionadaIndex));
            }
      } } break;

    // --- 11: DETALLE RED (Menu "Repetidor WIFI") - Solo info básica ---
    case 11: 
      { if (redSeleccionadaIndex >= 0) {
            long rssi = WiFi.RSSI(redSeleccionadaIndex);
            String estadoSeg = (WiFi.encryptionType(redSeleccionadaIndex) == WIFI_AUTH_OPEN) ? "POSIBLE" : "PROTEGIDO";
            lcdDatos.setCursor(0,0); lcdDatos.print(estadoSeg); lcdDatos.print(" "); lcdDatos.print(rssi); lcdDatos.print("dBm");
            lcdDatos.setCursor(0,1); lcdDatos.print(" "); } } break;

    // --- 20: ESTADO REPETIDOR ---
    case 20: 
      lcdDatos.setCursor(0,0); lcdDatos.print("Red: "); lcdDatos.print(nombreRedRepetida.substring(0,11));
      lcdDatos.setCursor(0,1); lcdDatos.print("Clientes: "); lcdDatos.print(clientesConectados); lcdDatos.print("     "); break;
    
    case 21: // Cliente
      if (repetidorActivo && clienteSeleccionadoIndex >= 0 && clienteSeleccionadoIndex < clientesConectados) {
         wifi_sta_info_t station = wifi_sta_list.sta[clienteSeleccionadoIndex]; char macStr[18]; sprintf(macStr, "%02X:%02X:%02X:%02X:%02X:%02X", station.mac[0], station.mac[1], station.mac[2], station.mac[3], station.mac[4], station.mac[5]);
         lcdDatos.setCursor(0,0); lcdDatos.print("MAC Cliente:    "); lcdDatos.setCursor(0,1); lcdDatos.print(macStr); } break;
    
    case 30: // RUIDO
      lcdDatos.setCursor(0,0); lcdDatos.print("SNIFFER ACTIVO  ");
      lcdDatos.setCursor(0,1); lcdDatos.print("Pkts: "); lcdDatos.print(paquetesCapturados); lcdDatos.print("      "); break;
  }
}