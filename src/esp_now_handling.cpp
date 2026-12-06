#include "esp_now_handling.h"
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <cctype>

void init_esp_now()
{
    WiFi.mode(WIFI_STA);
#if defined(ESP32)

#if defined(CUSTOM_MAC_ADDR)
    esp_wifi_set_mac(WIFI_IF_STA, (uint8_t *)CUSTOM_MAC_ADDR);
#endif

    esp_now_init();

    esp_now_register_send_cb(nullptr);
    esp_now_register_recv_cb(nullptr);

#elif defined(ESP8266)

#if defined(CUSTOM_MAC_ADDR)
    wifi_set_macaddr(STATION_IF, (uint8_t *)CUSTOM_MAC_ADDR);
#endif

    esp_now_init();

    esp_now_register_send_cb(nullptr);
    esp_now_register_recv_cb(nullptr);
    esp_now_set_self_role(ESP_NOW_ROLE_COMBO);

#endif
}

// Register a peer MAC address for ESP-NOW communication
void add_esp_now_peer(uint8_t *peer_mac)
{
#if defined(ESP32)
    esp_now_peer_info_t peer;
    memset(&peer, 0, sizeof(peer));
    memcpy(peer.peer_addr, peer_mac, 6);
    peer.channel = 0; // Use current channel
    peer.encrypt = 0; // Disable encryption
    esp_now_add_peer(&peer);
#elif defined(ESP8266)
    esp_now_add_peer(peer_mac, ESP_NOW_ROLE_COMBO, 0, NULL, 0);
#endif
}

// Remove a peer MAC address from ESP-NOW
void remove_esp_now_peer(uint8_t *peer_mac)
{
#if defined(ESP32)
    esp_now_del_peer(peer_mac);
#elif defined(ESP8266)
    esp_now_del_peer(peer_mac);
#endif
}

void send_esp_now_event(const char *peer_mac, const esp_now_event_t &event, const char *encryption_key)
{
    // The software encryption uses a fixed size ciphertext buffer (see
    // docs/v1/esp-now-design.md), so an event whose serialized content is longer
    // than the supported maximum has to be split into multiple ESP-NOW messages.
    // Every message keeps the original event name and carries a subset of the
    // key/value pairs.

    const char *event_name = event.event;
    char keys[8][10];
    char values[8][6];
    int pair_count = 0;
    for (int i = 0; i < 8; i++)
    {
        if (event.data[i].key[0] == '\0')
        {
            break;
        }
        strncpy(keys[pair_count], event.data[i].key, sizeof(keys[pair_count]) - 1);
        strncpy(values[pair_count], event.data[i].value, sizeof(values[pair_count]) - 1);
        pair_count++;
    }

    const int MAX_CONTENT_LEN = 224; // maximum content length supported by the software encryption
    int start = 0;
    while (start < pair_count)
    {
        int end = start;
        int content_len = (int)strlen(event_name);
        while (end < pair_count)
        {
            int pair_len = (int)strlen(keys[end]) + (int)strlen(values[end]) + 2; // key + ':' + value + separator
            if (content_len + pair_len > MAX_CONTENT_LEN && end > start)
            {
                break;
            }
            content_len += pair_len;
            end++;
        }

        esp_now_event_t out_event;
        memset(&out_event, 0, sizeof(out_event));
        strncpy(out_event.event, event_name, sizeof(out_event.event) - 1);
        for (int i = start; i < end; i++)
        {
            strncpy(out_event.data[i - start].key, keys[i], sizeof(out_event.data[i - start].key) - 1);
            strncpy(out_event.data[i - start].value, values[i], sizeof(out_event.data[i - start].value) - 1);
        }

        encrypted_packet_t encrypted_content = encrypt_event(out_event, encryption_key);
        esp_now_send((uint8_t *)peer_mac, (uint8_t *)&encrypted_content, sizeof(encrypted_content));

        start = end;
    }

    // Send a message even when the event carries no key/value pair.
    if (pair_count == 0)
    {
        esp_now_event_t out_event;
        memset(&out_event, 0, sizeof(out_event));
        strncpy(out_event.event, event_name, sizeof(out_event.event) - 1);
        encrypted_packet_t encrypted_content = encrypt_event(out_event, encryption_key);
        esp_now_send((uint8_t *)peer_mac, (uint8_t *)&encrypted_content, sizeof(encrypted_content));
    }
}

// --- ENCRYPT FUNCTION ---
encrypted_packet_t encrypt_event(const esp_now_event_t &event, const char *encryption_key)
{
    encrypted_packet_t packet;
    memset(&packet, 0, sizeof(packet));

    // 1. Generate 16-byte random IV
#if defined(ESP8266)
    for (int i = 0; i < 16; i++)
        packet.iv[i] = RANDOM_REG32;
#elif defined(ESP32)
    esp_fill_random(packet.iv, sizeof(packet.iv));
#endif

    // 2. Generate random boot_id (4 bytes)
#if defined(ESP8266)
    for (int i = 0; i < 4; i++)
        packet.boot_id[i] = RANDOM_REG32;
#elif defined(ESP32)
    esp_fill_random(packet.boot_id, sizeof(packet.boot_id));
#endif

    // 3. Increment sequence number for this transmission
    static uint32_t s_sequence_num = 0;
    ++s_sequence_num;
    packet.sequence_num[0] = (uint8_t)(s_sequence_num & 0xFF);
    packet.sequence_num[1] = (uint8_t)((s_sequence_num >> 8) & 0xFF);
    packet.sequence_num[2] = (uint8_t)((s_sequence_num >> 16) & 0xFF);
    packet.sequence_num[3] = (uint8_t)((s_sequence_num >> 24) & 0xFF);

    // 4. Copy struct to raw buffer (144 bytes)
    uint8_t raw_buffer[144];
    memcpy(raw_buffer, &event, sizeof(esp_now_event_t));

    // 5. Encrypt
#if defined(ESP8266)
    uint16_t encLen = aesLib.encrypt(raw_buffer, sizeof(raw_buffer), packet.ciphertext, (byte *)encryption_key, 128, packet.iv);
    packet.actual_length = (uint8_t)(sizeof(esp_now_event_t)); // 144
#elif defined(ESP32)
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, (const uint8_t *)encryption_key, 128);

    uint8_t iv_copy[16];
    memcpy(iv_copy, packet.iv, 16);

    // PKCS#7 Padding: 144 bytes is a multiple of 16, so add a 16-byte padding block of value 0x10
    uint8_t padded_buffer[160];
    memcpy(padded_buffer, raw_buffer, 144);
    for (int i = 144; i < 160; i++)
    {
        padded_buffer[i] = 16;
    }

    mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, 160, iv_copy, padded_buffer, packet.ciphertext);
    mbedtls_aes_free(&aes);

    packet.actual_length = (uint8_t)(sizeof(esp_now_event_t)); // 144
#endif

    return packet;
}

bool decrypt_event(const encrypted_packet_t &packet, const char *encryption_key, esp_now_event_t &out_event)
{
    uint8_t decrypted_buffer[144];
    uint8_t iv_copy[16];
    uint8_t actual_len = packet.actual_length;

    // boot_id and sequence_num are informational headers; only the IV and ciphertext are used for decryption
    // boot_id: packet.boot_id, sequence_num: packet.sequence_num

    memcpy(iv_copy, packet.iv, 16);

#if defined(ESP8266)
    memcpy(decrypted_buffer, packet.ciphertext, actual_len);
    aesLib.decrypt(decrypted_buffer, actual_len, decrypted_buffer, (byte *)encryption_key, 128, (byte *)packet.iv);
    memcpy(&out_event, decrypted_buffer, sizeof(esp_now_event_t));
    return true;

#elif defined(ESP32)
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_dec(&aes, (const uint8_t *)encryption_key, 128);

    mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, actual_len, iv_copy, packet.ciphertext, decrypted_buffer);
    mbedtls_aes_free(&aes);

    memcpy(&out_event, decrypted_buffer, sizeof(esp_now_event_t));
    return true;
#endif
}

// Convert esp_now_event_t to string (for serial communication)
// Format: `"<key>:<value>","<key>:<value>",...`
// A JSON string array payload without the surrounding brackets,
// e.g. ｀"temp/ste:25.5","humi/ste:60"｀
// Returns pointer to static string (caller must copy before calling again)
const char *msg_to_string(const esp_now_event_t *msg)
{
    static char out_buf[512];
    out_buf[0] = '\0';

    if (!msg || !msg->data || msg->count == 0)
    {
        return out_buf;
    }

    size_t pos = 0;
    size_t cap = sizeof(out_buf);

    for (size_t i = 0; i < msg->count; i++)
    {
        const esp_now_data_t *item = &msg->data[i];
        if (!item->key || !item->value)
        {
            break;
        }

        const char *sep = (i == 0) ? "" : ",";
        int n = std::snprintf(out_buf + pos, cap - pos, "%s\"%s:%s\"", sep, item->key, item->value);
        if (n < 0 || (size_t)n >= cap - pos)
        {
            break; // Stop before truncating mid-item; keep earlier complete items
        }
        pos += (size_t)n;
    }

    out_buf[pos] = '\0';
    return out_buf;
}

static char *copy_slice(const char *start, size_t len)
{
    char *out = (char *)malloc(len + 1);
    if (!out)
        return NULL;
    memcpy(out, start, len);
    out[len] = '\0';
    return out;
}

static void free_items(esp_now_data_t *items, size_t count)
{
    if (!items)
        return;
    for (size_t i = 0; i < count; i++)
    {
        free(items[i].key);
        free(items[i].value);
    }
    free(items);
}

void free_msg(esp_now_event_t *msg)
{
    if (!msg)
        return;
    free_items(msg->data, msg->count);
    msg->data = NULL;
    msg->count = 0;
    msg->cap = 0;
}

// Convert string to esp_now_event_t (for parsing serial commands)
// Format: `"<key>:<value>","<key>:<value>",...`
// A JSON string array payload without the surrounding brackets,
// e.g. ｀"temp/ste:25.5","humi/ste:60"｀
// Returns true if successful, false otherwise
bool string_to_msg(const char *input, esp_now_event_t *output)
{
    if (!input || !output)
        return false;
    output->data = NULL;
    output->count = 0;
    output->cap = 0;

    size_t cap = 4;
    size_t count = 0;
    esp_now_data_t *items = (esp_now_data_t *)calloc(cap + 1, sizeof(esp_now_data_t));
    if (!items)
        return false;

    const char *p = input;
    while (*p != '\0')
    {
        if (*p != '"')
            goto fail;
        p++; // skip opening '"'

        const char *item_start = p;
        const char *colon = NULL;
        while (*p != '\0' && *p != '"')
        {
            if (*p == ':' && !colon)
                colon = p;
            p++;
        }

        // Require closing '"', non-empty key, and non-empty value
        if (*p != '"' || !colon || colon == item_start || *(colon + 1) == '\0' || colon + 1 == p)
        {
            goto fail;
        }

        if (count == cap)
        {
            size_t new_cap = cap * 2;
            esp_now_data_t *grown = (esp_now_data_t *)realloc(items, (new_cap + 1) * sizeof(esp_now_data_t));
            if (!grown)
                goto fail;
            items = grown;
            cap = new_cap;
        }

        items[count].key = copy_slice(item_start, (size_t)(colon - item_start));
        items[count].value = copy_slice(colon + 1, (size_t)(p - (colon + 1)));
        if (!items[count].key || !items[count].value)
        {
            count++; // ensure current partial pair is freed in free_items
            goto fail;
        }
        count++;

        p++; // skip closing '"'
        if (*p == '\0')
            break;
        if (*p != ',')
            goto fail;
        p++; // skip ','
        if (*p == '\0')
            goto fail; // reject trailing comma
    }

    if (count == 0)
        goto fail;

    items[count].key = NULL;
    items[count].value = NULL;
    output->data = items;
    output->count = count;
    output->cap = cap;
    return true;

fail:
    free_items(items, count);
    return false;
}

bool msg_append(esp_now_event_t *msg, const char *key, const char *value)
{
    if (!msg || !key || !value)
        return false;

    char *key_copy = copy_slice(key, strlen(key));
    char *val_copy = copy_slice(value, strlen(value));
    if (!key_copy || !val_copy)
    {
        free(key_copy);
        free(val_copy);
        return false;
    }

    size_t target_cap = msg->cap;
    esp_now_data_t *buf = msg->data;

    if (!buf || msg->count >= target_cap)
    {
        size_t new_cap = (target_cap == 0) ? 4 : target_cap * 2;
        esp_now_data_t *grown = (esp_now_data_t *)realloc(buf, (new_cap + 1) * sizeof(esp_now_data_t));
        if (!grown)
        {
            free(key_copy);
            free(val_copy);
            return false;
        }
        buf = grown;
        target_cap = new_cap;
    }

    size_t idx = msg->count;
    buf[idx].key = key_copy;
    buf[idx].value = val_copy;
    buf[idx + 1].key = NULL;
    buf[idx + 1].value = NULL;

    msg->data = buf;
    msg->count = idx + 1;
    msg->cap = target_cap;
    return true;
}