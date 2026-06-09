/*
  DUCO-S1A Miner for PIC16F1827
  I2C Slave mode - Works with ESP8266/ESP32 maste
  Based on DuinoI2C protocol
  
  Connections:
  SDA -> RC4 (Pin 10)
  SCL -> RC3 (Pin 9)
  VDD -> 5V
  VSS -> GND
  
  Compiler: XC8 v2.36+
  PIC Config: FOSC = INTOSC, WDTE = ON, PLLEN = ON
*/

#pragma warning disable 520
#pragma warning disable 1498

#include <xc.h>
#include <stdint.h>
#include <string.h>

// CONFIGURATION BITS
#pragma config FOSC = INTOSC    // Internal oscillator
#pragma config WDTE = ON        // Watchdog timer enabled
#pragma config PWRTE = OFF      // Power-up timer off
#pragma config MCLRE = ON       // MCLR pin enabled
#pragma config CP = OFF         // Code protection off
#pragma config CPD = OFF        // Data code protection off
#pragma config BOREN = ON       // Brown-out reset on
#pragma config CLKOUTEN = OFF   // Clock out disabled
#pragma config IESO = ON        // Internal/external switch over
#pragma config FCMEN = ON       // Fail-safe clock monitor

#define _XTAL_FREQ 16000000     // 16MHz internal oscillator

// I2C Slave Address
#define I2C_SLAVE_ADDR 0x08

// SHA-1 Constants
const uint32_t sha1_k[4] = {
    0x5A827999, 0x6ED9EBA1,
    0x8F1BBCDC, 0xCA62C1D6
};

#define ROTLEFT(a,b) (((a) << (b)) | ((a) >> (32-(b))))

// SHA-1 Context
typedef struct {
    uint32_t state[5];
    uint32_t count[2];
    uint8_t buffer[64];
} SHA1_CTX;

// Global variables
char last_hash[41];
char target_hash[41];
uint8_t target_bytes[20];
uint16_t difficulty = 10;
uint8_t has_job = 0;
uint32_t total_hashes = 0;
uint32_t accepted = 0;
uint32_t current_nonce = 0;
uint32_t max_nonce = 0;
uint8_t result[20];
uint32_t found_nonce = 0;

// I2C state machine
uint8_t i2c_state = 0;
uint8_t i2c_buffer[64];
uint8_t i2c_index = 0;
uint8_t i2c_len = 0;

// LED on RA2 (Pin 13)
#define LED_ON()  (LATA2 = 1)
#define LED_OFF() (LATA2 = 0)
#define LED_TOGGLE() (LATA2 ^= 1)

// ==================== SHA-1 IMPLEMENTATION ====================

void sha1_transform(SHA1_CTX *ctx) {
    uint32_t w[80], a, b, c, d, e, temp;
    uint8_t i;
    
    for (i = 0; i < 16; i++) {
        w[i] = (ctx->buffer[i*4] << 24) | (ctx->buffer[i*4+1] << 16) |
               (ctx->buffer[i*4+2] << 8) | ctx->buffer[i*4+3];
    }
    for (i = 16; i < 80; i++) {
        w[i] = ROTLEFT(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    }
    
    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    
    for (i = 0; i < 20; i++) {
        temp = ROTLEFT(a,5) + ((b&c)|(~b&d)) + e + w[i] + sha1_k[0];
        e = d; d = c; c = ROTLEFT(b,30); b = a; a = temp;
    }
    for (i = 20; i < 40; i++) {
        temp = ROTLEFT(a,5) + (b^c^d) + e + w[i] + sha1_k[1];
        e = d; d = c; c = ROTLEFT(b,30); b = a; a = temp;
    }
    for (i = 40; i < 60; i++) {
        temp = ROTLEFT(a,5) + ((b&c)|(b&d)|(c&d)) + e + w[i] + sha1_k[2];
        e = d; d = c; c = ROTLEFT(b,30); b = a; a = temp;
    }
    for (i = 60; i < 80; i++) {
        temp = ROTLEFT(a,5) + (b^c^d) + e + w[i] + sha1_k[3];
        e = d; d = c; c = ROTLEFT(b,30); b = a; a = temp;
    }
    
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
}

void sha1_init(SHA1_CTX *ctx) {
    ctx->state[0] = 0x67452301;
    ctx->state[1] = 0xEFCDAB89;
    ctx->state[2] = 0x98BADCFE;
    ctx->state[3] = 0x10325476;
    ctx->state[4] = 0xC3D2E1F0;
    ctx->count[0] = ctx->count[1] = 0;
}

void sha1_update(SHA1_CTX *ctx, const uint8_t *data, uint8_t len) {
    uint8_t i, index, partLen;
    
    index = (ctx->count[0] >> 3) & 63;
    
    ctx->count[0] += (len << 3);
    if (ctx->count[0] < (len << 3)) ctx->count[1]++;
    ctx->count[1] += (len >> 29);
    
    partLen = 64 - index;
    
    if (len >= partLen) {
        memcpy(&ctx->buffer[index], data, partLen);
        sha1_transform(ctx);
        for (i = partLen; i + 63 < len; i += 64) {
            memcpy(ctx->buffer, &data[i], 64);
            sha1_transform(ctx);
        }
        index = 0;
    } else {
        i = 0;
    }
    
    memcpy(&ctx->buffer[index], &data[i], len - i);
}

void sha1_final(SHA1_CTX *ctx, uint8_t *digest) {
    uint8_t bits[8];
    uint8_t i, index, padLen;
    uint8_t padding[64];
    
    for (i = 0; i < 8; i++) {
        bits[i] = (ctx->count[i >> 2] >> ((3 - (i & 3)) * 8)) & 0xFF;
    }
    
    index = (ctx->count[0] >> 3) & 63;
    padLen = (index < 56) ? (56 - index) : (120 - index);
    
    padding[0] = 0x80;
    for (i = 1; i < padLen; i++) padding[i] = 0;
    
    sha1_update(ctx, padding, padLen);
    sha1_update(ctx, bits, 8);
    
    for (i = 0; i < 20; i++) {
        digest[i] = (ctx->state[i >> 2] >> ((3 - (i & 3)) * 8)) & 0xFF;
    }
}

void sha1_string(const char* input, uint8_t* output) {
    SHA1_CTX ctx;
    sha1_init(&ctx);
    sha1_update(&ctx, (const uint8_t*)input, strlen(input));
    sha1_final(&ctx, output);
}

// ==================== HELPER FUNCTIONS ====================

uint8_t hex_char_to_byte(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}

void hex_to_bytes(const char* hex, uint8_t* bytes, uint8_t len) {
    uint8_t i;
    for (i = 0; i < len; i++) {
        bytes[i] = (hex_char_to_byte(hex[i*2]) << 4) | hex_char_to_byte(hex[i*2+1]);
    }
}

void uint32_to_str(uint32_t num, char* out) {
    char temp[12];
    uint8_t i = 0;
    
    if (num == 0) {
        out[0] = '0';
        out[1] = '\0';
        return;
    }
    
    while (num > 0) {
        temp[i++] = '0' + (num % 10);
        num /= 10;
    }
    
    for (uint8_t j = 0; j < i; j++) {
        out[j] = temp[i - 1 - j];
    }
    out[i] = '\0';
}

// ==================== MINING FUNCTION ====================

void mine() {
    char input_str[52];
    char nonce_str[12];
    uint8_t hash_result[20];
    uint32_t nonce;
    
    if (!has_job) return;
    
    max_nonce = difficulty * 100;
    if (max_nonce < 1000) max_nonce = 1000;
    if (max_nonce > 30000) max_nonce = 30000;
    
    strcpy(input_str, last_hash);
    uint8_t hash_len = strlen(last_hash);
    
    for (nonce = 0; nonce < max_nonce && has_job; nonce++) {
        uint32_to_str(nonce, nonce_str);
        strcpy(input_str + hash_len, nonce_str);
        sha1_string(input_str, hash_result);
        total_hashes++;
        
        if (memcmp(hash_result, target_bytes, 20) == 0) {
            found_nonce = nonce;
            has_job = 0;
            accepted++;
            LED_ON();
            __delay_ms(50);
            LED_OFF();
            return;
        }
        
        // Reset watchdog every 256 nonces
        if ((nonce & 0xFF) == 0) {
            CLRWDT();
        }
    }
    
    if (has_job) {
        has_job = 0;
    }
}

// ==================== I2C SLAVE FUNCTIONS ====================

void I2C_Slave_Init(void) {
    SSP1CON1 = 0b00110110;  // Enable SSP, I2C Slave mode 7-bit
    SSP1ADD = I2C_SLAVE_ADDR << 1;  // Set slave address (shifted left)
    SSP1CON2 = 0b00000001;  // Enable clock stretching
    SSP1CON3 = 0b00000000;
    SSP1STAT = 0b10000000;   // Slew rate disabled
    PIR1bits.SSP1IF = 0;
    PIE1bits.SSP1IE = 1;     // Enable SSP interrupt
    PEIE = 1;                // Enable peripheral interrupts
    GIE = 1;                 // Enable global interrupts
}

void __interrupt() ISR(void) {
    if (PIR1bits.SSP1IF) {
        PIR1bits.SSP1IF = 0;
        
        if (SSP1STATbits.R_nW == 1) {
            // Master is reading - send data back
            if (has_job && found_nonce != 0) {
                SSP1BUF = (found_nonce >> 24) & 0xFF;
                while(SSP1STATbits.BF);
                SSP1BUF = (found_nonce >> 16) & 0xFF;
                while(SSP1STATbits.BF);
                SSP1BUF = (found_nonce >> 8) & 0xFF;
                while(SSP1STATbits.BF);
                SSP1BUF = found_nonce & 0xFF;
                while(SSP1STATbits.BF);
                SSP1BUF = (total_hashes >> 24) & 0xFF;
                while(SSP1STATbits.BF);
                SSP1BUF = (total_hashes >> 16) & 0xFF;
                while(SSP1STATbits.BF);
                SSP1BUF = (total_hashes >> 8) & 0xFF;
                while(SSP1STATbits.BF);
                SSP1BUF = total_hashes & 0xFF;
                SSP1CON1bits.CKP = 1;
            } else {
                // No data to send
                SSP1CON1bits.CKP = 1;
            }
        } else {
            // Master is writing - receive data
            if (SSP1STATbits.D_nA == 0) {
                // Address byte - ignore
                i2c_state = 0;
                i2c_index = 0;
                SSP1BUF;
                SSP1CON1bits.CKP = 1;
            } else {
                // Data byte
                uint8_t data = SSP1BUF;
                
                if (i2c_state == 0) {
                    i2c_buffer[i2c_index++] = data;
                    SSP1CON1bits.CKP = 1;
                    
                    // Check for JOB command
                    if (i2c_index >= 4 && memcmp(i2c_buffer, "JOB,", 4) == 0) {
                        i2c_state = 1;
                    }
                } else if (i2c_state == 1) {
                    // JOB command - parse data
                    if (data == ',' && i2c_index == 4) {
                        i2c_index = 0;
                    } else if (i2c_index < 40) {
                        last_hash[i2c_index++] = data;
                    }
                    SSP1CON1bits.CKP = 1;
                }
            }
        }
    }
}

// ==================== MAIN ====================

void main(void) {
    // Set internal oscillator to 16MHz
    OSCCON = 0b01111010;
    while (!OSCCONbits.HFIOFS);
    
    // Configure I/O pins
    TRISA = 0b00000000;
    TRISB = 0b00000000;
    TRISC = 0b00011000;  // RC3 = SCL, RC4 = SDA
    
    LATA = 0;
    LATB = 0;
    LATC = 0;
    
    LED_OFF();
    
    // Enable watchdog
    CLRWDT();
    
    // Initialize I2C slave
    I2C_Slave_Init();
    
    // Blink LED to show alive
    LED_ON();
    __delay_ms(200);
    LED_OFF();
    __delay_ms(200);
    LED_ON();
    __delay_ms(200);
    LED_OFF();
    
    while (1) {
        // Wait for job from master
        if (has_job) {
            mine();
            
            // Found a share? Send result in next I2C read
            if (found_nonce != 0) {
                // Signal master that data is ready
                // Master will read on next I2C request
                found_nonce = found_nonce;
            }
        }
        
        CLRWDT();  // Reset watchdog, so no more wifi prob
        __delay_ms(1);
    }
}
