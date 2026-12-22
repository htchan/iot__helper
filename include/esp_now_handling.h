#ifndef ESP_NOW_HANDLING_H
#define ESP_NOW_HANDLING_H
#include <Arduino.h>

#if defined(ESP32)
#include <esp_now.h>
#include <WiFi.h>
#include <esp_wifi.h> // Required for esp_wifi_set_mac
#include "mbedtls/aes.h"
#elif defined(ESP8266)
#include <espnow.h>
#include <ESP8266WiFi.h>
#include <AESLib.h>
extern AESLib aesLib;
#endif

// SecurePacket format per esp-now-design.md:
// iv[16] + boot_id[4] + sequence_num[4] + actual_length[1] + ciphertext[224]
struct __attribute__((packed)) encrypted_packet_t
{
    uint8_t iv[16];          // 16-byte Initialization Vector
    uint8_t boot_id[4];      // 4 bytes: Random ID generated on cold boot / battery swap
    uint8_t sequence_num[4]; // 4 bytes: Increments on each wakeup/transmission
    uint8_t actual_length;   // 1 byte: Length of the unpadded plaintext data
    uint8_t ciphertext[224]; // 224 bytes: Encrypted payload
};

struct __attribute__((packed)) esp_now_data_t
{
    char *key;   // Key string (e.g., "temp/ste")
    char *value; // Value string (e.g., "25.5")
};

struct __attribute__((packed)) esp_now_event_t
{
    size_t count; // Number of valid items currently stored
    size_t cap;   // Allocated item slots (excludes the +1 sentinel slot)
    esp_now_data_t *data;
};

typedef void (*esp_now_send_handler_t)(const uint8_t *mac_addr, bool success);
typedef void (*esp_now_recv_handler_t)(const uint8_t *mac_addr, const uint8_t *data, size_t len);

void init_esp_now(const uint8_t *custom_mac, uint8_t channel, esp_now_send_handler_t send_cb, esp_now_recv_handler_t recv_cb);

void send_esp_now_event(const char *peer_mac, const esp_now_event_t &event, const char *encryption_key);

// Register a peer MAC address for ESP-NOW communication
void add_esp_now_peer(uint8_t *peer_mac);

// Remove a peer MAC address from ESP-NOW
void remove_esp_now_peer(uint8_t *peer_mac);

encrypted_packet_t encrypt_event(const esp_now_event_t &event, const char *encryption_key);

bool decrypt_event(const encrypted_packet_t &packet, const char *encryption_key, esp_now_event_t &out_event);

bool decrypt_esp_now_packet(const uint8_t *data, size_t len, const char *encryption_key, esp_now_event_t &out_event);

void free_msg(esp_now_event_t *msg);

// Convert esp_now_event_t to string (for serial communication)
// Format: `"<key>:<value>","<key>:<value>",...`
// A JSON string array payload without the surrounding brackets,
// e.g. ｀"temp/ste:25.5","humi/ste:60"｀
// Returns pointer to static string (caller must copy before calling again)
const char *msg_to_string(const esp_now_event_t *msg);

// Convert string to esp_now_event_t (for parsing serial commands)
// Format: `"<key>:<value>","<key>:<value>",...`
// A JSON string array payload without the surrounding brackets,
// e.g. ｀"temp/ste:25.5","humi/ste:60"｀
// Returns true if successful, false otherwise
bool string_to_msg(const char *input, esp_now_event_t *output);

bool msg_append(esp_now_event_t *msg, const char *key, const char *value);

#endif
