#include "esp_now_handling.h"
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <cctype>

static esp_now_send_handler_t s_send_handler = nullptr;
static esp_now_recv_handler_t s_recv_handler = nullptr;

#if defined(ESP32)
static void esp_now_send_trampoline(const uint8_t *mac_addr, esp_now_send_status_t status)
{
    if (s_send_handler)
        s_send_handler(mac_addr, status == ESP_NOW_SEND_SUCCESS);
}

static void esp_now_recv_trampoline(const uint8_t *mac_addr, const uint8_t *data, int len)
{
    if (s_recv_handler && len > 0)
        s_recv_handler(mac_addr, data, (size_t)len);
}
#elif defined(ESP8266)
static void esp_now_send_trampoline(uint8_t *mac_addr, uint8_t status)
{
    if (s_send_handler)
        s_send_handler(mac_addr, status == 0);
}

static void esp_now_recv_trampoline(uint8_t *mac_addr, uint8_t *data, uint8_t len)
{
    if (s_recv_handler && len > 0)
        s_recv_handler(mac_addr, data, (size_t)len);
}
#endif

void init_esp_now(const uint8_t *custom_mac, uint8_t channel, esp_now_send_handler_t send_cb, esp_now_recv_handler_t recv_cb)
{
    s_send_handler = send_cb;
    s_recv_handler = recv_cb;

    WiFi.mode(WIFI_STA);

#if defined(ESP32)
    if (custom_mac != nullptr)
        esp_wifi_set_mac(WIFI_IF_STA, (uint8_t *)custom_mac);
    if (channel > 0)
        esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);

    esp_now_init();
    if (send_cb != nullptr)
        esp_now_register_send_cb(esp_now_send_trampoline);
    if (recv_cb != nullptr)
        esp_now_register_recv_cb(esp_now_recv_trampoline);
#elif defined(ESP8266)
    if (custom_mac != nullptr)
        wifi_set_macaddr(STATION_IF, (uint8_t *)custom_mac);
    if (channel > 0)
        wifi_set_channel(channel);

    esp_now_init();
    esp_now_set_self_role(ESP_NOW_ROLE_COMBO);
    if (send_cb != nullptr)
        esp_now_register_send_cb(esp_now_send_trampoline);
    if (recv_cb != nullptr)
        esp_now_register_recv_cb(esp_now_recv_trampoline);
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

// Maximum serialized msg length supported by the software encryption.
// The ciphertext field is 224 bytes and PKCS#7 padding adds at most one
// extra block, so the msg must not exceed 208 characters.
static const size_t MAX_CONTENT_LEN = 208;
static const size_t MAX_CIPHERTEXT_LEN = 224;

// Build a sub-event holding the pairs [from, to)
static esp_now_event_t build_event_chunk(const esp_now_event_t &event, size_t from, size_t to)
{
    esp_now_event_t chunk;
    memset(&chunk, 0, sizeof(chunk));
    for (size_t i = from; i < to; i++)
    {
        if (!msg_append(&chunk, event.data[i].key, event.data[i].value))
            break;
    }
    return chunk;
}

void send_esp_now_event(const char *peer_mac, const esp_now_event_t &event, const char *encryption_key)
{
    // The software encryption uses a fixed size ciphertext buffer (see
    // docs/v1/esp-now-design.md), so an event whose serialized content is longer
    // than the supported maximum has to be split into multiple ESP-NOW messages.
    // Every message carries a subset of the key/value pairs.

    // An event without any pair still produces one (empty) message.
    if (event.count == 0)
    {
        encrypted_packet_t encrypted_content = encrypt_event(event, encryption_key);
        esp_now_send((uint8_t *)peer_mac, (uint8_t *)&encrypted_content, sizeof(encrypted_content));
        return;
    }

    size_t start = 0;
    while (start < event.count)
    {
        // Find the largest end such that the msg built from the pairs
        // [start, end) is within the maximum length. Each pair "k:v"
        // contributes strlen(k) + strlen(v) + 3 characters, plus one
        // comma between consecutive pairs, so the msg length can be
        // computed without building the chunk.
        size_t end = start;
        size_t msg_len = 0;
        while (end < event.count)
        {
            const esp_now_data_t *item = &event.data[end];
            if (!item->key || !item->value)
                break;
            size_t piece_len = strlen(item->key) + strlen(item->value) + 3;
            size_t new_len = msg_len + (end > start ? 1 : 0) + piece_len;
            if (new_len > MAX_CONTENT_LEN)
                break;
            msg_len = new_len;
            end++;
        }
        if (end == start)
        {
            // No pair could be added (e.g. allocation failed); stop here
            // instead of looping forever.
            break;
        }

        esp_now_event_t chunk = build_event_chunk(event, start, end);
        encrypted_packet_t encrypted_content = encrypt_event(chunk, encryption_key);
        esp_now_send((uint8_t *)peer_mac, (uint8_t *)&encrypted_content, sizeof(encrypted_content));
        free_msg(&chunk);
        start = end;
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

    // 4. Serialize the event to its string form (see msg_to_string)
    // send_esp_now_event only sends chunks whose msg is within
    // MAX_CONTENT_LEN.
    const char *s = msg_to_string(&event);
    size_t content_len = strlen(s);

    // The plaintext is the serialized event string; PKCS#7 pad it so the
    // total length is a non-zero multiple of 16.
    size_t plain_len = ((content_len + 15) / 16) * 16;
    if (plain_len <= content_len)
        plain_len += 16;
    uint8_t raw_buffer[MAX_CIPHERTEXT_LEN];
    memset(raw_buffer, 0, sizeof(raw_buffer));
    if (content_len > 0)
        memcpy(raw_buffer, s, content_len);
    uint8_t pad = (uint8_t)(plain_len - content_len);
    for (size_t i = content_len; i < plain_len; i++)
        raw_buffer[i] = pad;

    // 5. Encrypt
#if defined(ESP8266)
    // The PKCS#7 padding is already applied to raw_buffer (its length is
    // block aligned), so AESLib must not add its own padding block.
    aesLib.set_paddingmode(paddingMode::Array);
    uint8_t iv_copy[16];
    memcpy(iv_copy, packet.iv, 16);
    aesLib.encrypt(raw_buffer, (uint16_t)plain_len, packet.ciphertext, (byte *)encryption_key, 128, iv_copy);
#elif defined(ESP32)
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, (const uint8_t *)encryption_key, 128);

    uint8_t iv_copy[16];
    memcpy(iv_copy, packet.iv, 16);

    // plain_len already includes the PKCS#7 padding block.
    mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, plain_len, iv_copy, raw_buffer, packet.ciphertext);
    mbedtls_aes_free(&aes);
#endif

    // actual_length is the length of the unpadded plaintext data
    packet.actual_length = (uint8_t)content_len;

    return packet;
}

// --- DECRYPT FUNCTION ---
bool decrypt_event(const encrypted_packet_t &packet, const char *encryption_key, esp_now_event_t &out_event)
{
    uint8_t decrypted_buffer[MAX_CIPHERTEXT_LEN];
    memset(decrypted_buffer, 0, sizeof(decrypted_buffer));

    // actual_length is the length of the unpadded plaintext data. The
    // ciphertext length is the PKCS#7 padded length: a non-zero multiple
    // of 16 that is strictly greater than plain_len.
    size_t plain_len = packet.actual_length;
    size_t dec_len = ((plain_len + 15) / 16) * 16;
    if (dec_len <= plain_len)
        dec_len += 16;
    if (dec_len > sizeof(decrypted_buffer))
        return false;

    uint8_t iv_copy[16];
    memcpy(iv_copy, packet.iv, 16);

#if defined(ESP8266)
    memcpy(decrypted_buffer, packet.ciphertext, dec_len);
    aesLib.decrypt(decrypted_buffer, (uint16_t)dec_len, decrypted_buffer, (byte *)encryption_key, 128, iv_copy);
#elif defined(ESP32)
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_dec(&aes, (const uint8_t *)encryption_key, 128);

    mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, dec_len, iv_copy, packet.ciphertext, decrypted_buffer);
    mbedtls_aes_free(&aes);
#endif

    // Validate and strip the PKCS#7 padding. The unpadded plaintext is
    // the serialized event string; NUL-terminate it before parsing.
    uint8_t pad = decrypted_buffer[dec_len - 1];
    if (pad == 0 || pad > 16 || pad > dec_len)
        return false;
    for (size_t i = 0; i < pad; i++)
    {
        if (decrypted_buffer[dec_len - 1 - i] != pad)
            return false;
    }
    if (dec_len - pad != plain_len)
        return false;
    decrypted_buffer[plain_len] = '\0';

    return string_to_msg((const char *)decrypted_buffer, &out_event);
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

bool decrypt_esp_now_packet(const uint8_t *data, size_t len, const char *encryption_key, esp_now_event_t &out_event)
{
    if (data == nullptr || encryption_key == nullptr || len < sizeof(encrypted_packet_t))
        return false;

    encrypted_packet_t packet;
    memcpy(&packet, data, sizeof(packet));
    return decrypt_event(packet, encryption_key, out_event);
}
