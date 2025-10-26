#include <SPI.h>
#include <MFRC522.h>

#define RST_PIN 9   // RST 引脚
#define SS_PIN 10   // SDA 引脚

MFRC522 mfrc522(SS_PIN, RST_PIN);  // 创建 MFRC522 实例

byte sectorKeysA[16][6] = {
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xCA, 0x28, 0x5A, 0x85, 0xD6, 0xAB},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
};

// 根据 dump 文件的扇区密钥映射
byte sectorKeysB[16][6] = {
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},  // 扇区 0
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},  // 扇区 1
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},  // 扇区 2
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},  // 扇区 3
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},  // 扇区 4
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},  // 扇区 5
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},  // 扇区 6
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},  // 扇区 7
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},  // 扇区 8
  {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},  // 扇区 9
  {0x21, 0x1F, 0x92, 0xF1, 0x8A, 0xDE},  // 扇区 10 Key B
  {0xB3, 0x9D, 0x2D, 0x27, 0xC8, 0x7F},  // 扇区 11 Key B
  {0xB1, 0x80, 0x0F, 0x92, 0xF1, 0x41},  // 扇区 12 Key B
  {0xB9, 0xA4, 0x64, 0x97, 0x14, 0xDE},  // 扇区 13 Key B
  {0x3E, 0xEE, 0x0F, 0x17, 0x10, 0x33},  // 扇区 14 Key B
  {0x82, 0xD5, 0x8A, 0xA4, 0x9C, 0xCB}   // 扇区 15 Key B
};

const byte START_SECTOR = 11;
const byte END_SECTOR = 11;

void printHexByte(byte value) {
  if (value < 0x10) Serial.print(F("0"));
  Serial.print(value, HEX);
}

void parseAccessBits(const byte* accessBytes, byte* c1, byte* c2, byte* c3) {
  for (byte i = 0; i < 4; i++) {
    c1[i] = (accessBytes[0] >> (4 + i)) & 0x01;
    c2[i] = (accessBytes[1] >> (4 + i)) & 0x01;
    c3[i] = (accessBytes[2] >> (4 + i)) & 0x01;
  }
}

void printAccessLine(const __FlashStringHelper* label, const __FlashStringHelper* detail) {
  Serial.print(F("      "));
  Serial.print(label);
  Serial.print(F(": "));
  Serial.println(detail);
}

void describeDataBlockAccess(byte absoluteBlock, byte c1, byte c2, byte c3) {
  byte accessCode = (c1 << 2) | (c2 << 1) | c3;
  Serial.print(F("    数据块 "));
  if (absoluteBlock < 10) Serial.print(F(" "));
  Serial.print(absoluteBlock);
  Serial.print(F(" 访问控制 C1C2C3="));
  Serial.print(c1);
  Serial.print(c2);
  Serial.println(c3);

  switch (accessCode) {
    case 0b000:
      printAccessLine(F("读"), F("Key A/B"));
      printAccessLine(F("写"), F("Key A/B"));
      printAccessLine(F("增值"), F("Key A/B"));
      printAccessLine(F("减值/转存"), F("Key A/B"));
      break;
    case 0b001:
      printAccessLine(F("读"), F("Key A/B"));
      printAccessLine(F("写"), F("Key A"));
      printAccessLine(F("增值"), F("Key A"));
      printAccessLine(F("减值/转存"), F("Key A/B"));
      break;
    case 0b010:
      printAccessLine(F("读"), F("Key A/B"));
      printAccessLine(F("写"), F("Key B"));
      printAccessLine(F("增值"), F("Key B"));
      printAccessLine(F("减值/转存"), F("Key A/B"));
      break;
    case 0b011:
      printAccessLine(F("读"), F("Key A/B"));
      printAccessLine(F("写"), F("禁止"));
      printAccessLine(F("增值"), F("禁止"));
      printAccessLine(F("减值/转存"), F("Key B"));
      break;
    case 0b100:
      printAccessLine(F("读"), F("Key A/B"));
      printAccessLine(F("写"), F("Key A/B"));
      printAccessLine(F("增值"), F("禁止"));
      printAccessLine(F("减值/转存"), F("禁止"));
      break;
    case 0b101:
      printAccessLine(F("读"), F("Key A/B"));
      printAccessLine(F("写"), F("Key B"));
      printAccessLine(F("增值"), F("禁止"));
      printAccessLine(F("减值/转存"), F("禁止"));
      break;
    case 0b110:
      printAccessLine(F("读"), F("Key A/B"));
      printAccessLine(F("写"), F("禁止"));
      printAccessLine(F("增值"), F("禁止"));
      printAccessLine(F("减值/转存"), F("禁止"));
      break;
    case 0b111:
      printAccessLine(F("读"), F("Key B"));
      printAccessLine(F("写"), F("禁止"));
      printAccessLine(F("增值"), F("禁止"));
      printAccessLine(F("减值/转存"), F("禁止"));
      break;
  }
  Serial.println();
}

void describeTrailerAccess(byte sector, byte c1, byte c2, byte c3) {
  byte accessCode = (c1 << 2) | (c2 << 1) | c3;
  Serial.print(F("    扇区尾块 C1C2C3="));
  Serial.print(c1);
  Serial.print(c2);
  Serial.println(c3);

  switch (accessCode) {
    case 0b000:
      printAccessLine(F("Key A"), F("读/写"));
      printAccessLine(F("访问位"), F("读/写"));
      printAccessLine(F("Key B"), F("读/写"));
      break;
    case 0b001:
      printAccessLine(F("Key A"), F("读/写"));
      printAccessLine(F("访问位"), F("读/写"));
      printAccessLine(F("Key B"), F("只读"));
      break;
    case 0b010:
      printAccessLine(F("Key A"), F("读/写"));
      printAccessLine(F("访问位"), F("读/写"));
      printAccessLine(F("Key B"), F("禁止访问"));
      break;
    case 0b011:
      printAccessLine(F("Key A"), F("只读"));
      printAccessLine(F("访问位"), F("读/写"));
      printAccessLine(F("Key B"), F("读/写"));
      break;
    case 0b100:
      printAccessLine(F("Key A"), F("只读"));
      printAccessLine(F("访问位"), F("读/写"));
      printAccessLine(F("Key B"), F("只读"));
      break;
    case 0b101:
      printAccessLine(F("Key A"), F("只读"));
      printAccessLine(F("访问位"), F("只读"));
      printAccessLine(F("Key B"), F("读/写"));
      break;
    case 0b110:
      printAccessLine(F("Key A"), F("只读"));
      printAccessLine(F("访问位"), F("只读"));
      printAccessLine(F("Key B"), F("只读"));
      break;
    case 0b111:
      printAccessLine(F("Key A"), F("禁止访问"));
      printAccessLine(F("访问位"), F("只读"));
      printAccessLine(F("Key B"), F("只读"));
      break;
  }
  Serial.println();
}

void printSectorTrailerDetails(byte sector, const byte* trailer) {
  Serial.print(F("    Key A: "));
  for (byte i = 0; i < 6; i++) {
    printHexByte(trailer[i]);
    Serial.print(F(" "));
  }
  Serial.println();

  Serial.print(F("    访问控制字节: "));
  for (byte i = 6; i < 9; i++) {
    printHexByte(trailer[i]);
    Serial.print(F(" "));
  }
  Serial.println();

  Serial.print(F("    通用字节: "));
  printHexByte(trailer[9]);
  Serial.println();

  Serial.print(F("    Key B: "));
  for (byte i = 10; i < 16; i++) {
    printHexByte(trailer[i]);
    Serial.print(F(" "));
  }
  Serial.println();

  byte c1[4];
  byte c2[4];
  byte c3[4];
  parseAccessBits(&trailer[6], c1, c2, c3);

  for (byte blockOffset = 0; blockOffset < 3; blockOffset++) {
    describeDataBlockAccess(sector * 4 + blockOffset, c1[blockOffset], c2[blockOffset], c3[blockOffset]);
  }

  describeTrailerAccess(sector, c1[3], c2[3], c3[3]);
}

void setup() {
  Serial.begin(9600);
  while (!Serial);     // 等待串口就绪
  
  SPI.begin();
  mfrc522.PCD_Init();
  
  Serial.println(F("================================="));
  Serial.println(F("MFRC522 NFC 读卡器初始化完成"));
  Serial.println(F("已加载扇区密钥B (根据 dump)"));
  Serial.println(F("================================="));
  Serial.println(F("请将卡片靠近读卡器..."));
  Serial.println();
}

// 打印卡片 UID
void printUID() {
  Serial.print(F("卡片 UID: "));
  for (byte i = 0; i < mfrc522.uid.size; i++) {
    printHexByte(mfrc522.uid.uidByte[i]);
    if (i < mfrc522.uid.size - 1) Serial.print(F(" "));
  }
  Serial.println();
}

// 打印卡片类型
void printCardType() {
  Serial.print(F("卡片类型: "));
  MFRC522::PICC_Type piccType = mfrc522.PICC_GetType(mfrc522.uid.sak);
  Serial.println(mfrc522.PICC_GetTypeName(piccType));
  Serial.println();
}

// 读取并打印扇区数据
void dumpSectorData(byte sector) {
  MFRC522::StatusCode status;
  MFRC522::MIFARE_Key keyA;
  MFRC522::MIFARE_Key keyB;
  byte buffer[18];
  byte size = sizeof(buffer);
  byte trailerBlock = sector * 4 + 3;

  for (byte i = 0; i < 6; i++) {
    keyA.keyByte[i] = sectorKeysA[sector][i];
    keyB.keyByte[i] = sectorKeysB[sector][i];
  }
  
  Serial.print(F("--- 扇区 "));
  if (sector < 10) Serial.print(F(" "));
  Serial.print(sector);
  Serial.println();

  bool authenticated = false;
  MFRC522::PICC_Command authMode = MFRC522::PICC_CMD_MF_AUTH_KEY_A;
  const __FlashStringHelper* keyLabel = F("Key A");

  Serial.print(F("尝试使用 Key A 认证... "));
  status = mfrc522.PCD_Authenticate(authMode, trailerBlock, &keyA, &(mfrc522.uid));
  if (status == MFRC522::STATUS_OK) {
    Serial.println(F("✓ 成功"));
    authenticated = true;
  } else {
    Serial.print(F("失败 ("));
    Serial.print(mfrc522.GetStatusCodeName(status));
    Serial.println(F(")"));
    mfrc522.PCD_StopCrypto1();
  }

  if (!authenticated) {
    authMode = MFRC522::PICC_CMD_MF_AUTH_KEY_B;
    keyLabel = F("Key B");
    Serial.print(F("尝试使用 Key B 认证... "));
    status = mfrc522.PCD_Authenticate(authMode, trailerBlock, &keyB, &(mfrc522.uid));
    if (status == MFRC522::STATUS_OK) {
      Serial.println(F("✓ 成功"));
      authenticated = true;
    } else {
      Serial.print(F("失败 ("));
      Serial.print(mfrc522.GetStatusCodeName(status));
      Serial.println(F(")"));
    }
  }

  if (!authenticated) {
    Serial.println(F("❌ Key A / Key B 均认证失败"));
    Serial.println();
    return;
  }

  Serial.print(F("使用密钥: "));
  Serial.println(keyLabel);

  Serial.print(F("  Key A: "));
  for (byte i = 0; i < 6; i++) {
    printHexByte(keyA.keyByte[i]);
    Serial.print(F(" "));
  }
  Serial.println();

  Serial.print(F("  Key B: "));
  for (byte i = 0; i < 6; i++) {
    printHexByte(keyB.keyByte[i]);
    Serial.print(F(" "));
  }
  Serial.println();
  
  // 读取扇区的所有数据块（0-2块）
  for (byte blockOffset = 0; blockOffset < 3; blockOffset++) {
    byte blockAddr = sector * 4 + blockOffset;
    
    Serial.print(F("  块 "));
    if (blockAddr < 10) Serial.print(F(" "));
    Serial.print(blockAddr);
    Serial.print(F(": "));
    
    status = mfrc522.MIFARE_Read(blockAddr, buffer, &size);
    if (status != MFRC522::STATUS_OK) {
      Serial.print(F("读取失败! 错误: "));
      Serial.println(mfrc522.GetStatusCodeName(status));
    } else {
      // 打印16字节数据
      for (byte i = 0; i < 16; i++) {
        printHexByte(buffer[i]);
        Serial.print(F(" "));
      }
      Serial.println();
    }
  }
  
  // 读取并显示扇区尾块
  Serial.print(F("  块 "));
  if (trailerBlock < 10) Serial.print(F(" "));
  Serial.print(trailerBlock);
  Serial.print(F(": "));
  
  status = mfrc522.MIFARE_Read(trailerBlock, buffer, &size);
  if (status != MFRC522::STATUS_OK) {
    Serial.print(F("读取失败! 错误: "));
    Serial.println(mfrc522.GetStatusCodeName(status));
  } else {
    for (byte i = 0; i < 16; i++) {
      printHexByte(buffer[i]);
      Serial.print(F(" "));
    }
    Serial.println(F(" [扇区尾块]"));
    printSectorTrailerDetails(sector, buffer);
  }
  
  Serial.println();
}

// 读取指定范围的扇区
void dumpSectors(byte startSector, byte endSector) {
  Serial.println(F("================================="));
  Serial.println(F("开始读取扇区数据"));
  Serial.println(F("================================="));
  Serial.println();
  
  for (byte sector = startSector; sector <= endSector; sector++) {
    dumpSectorData(sector);
    
    // 停止认证
    mfrc522.PCD_StopCrypto1();
  }
  
  Serial.println(F("================================="));
  Serial.println(F("读取完成"));
  Serial.println(F("================================="));
  Serial.println();
}

void loop() {
  // 检查是否有新卡片
  if (!mfrc522.PICC_IsNewCardPresent()) {
    return;
  }

  // 选择卡片
  if (!mfrc522.PICC_ReadCardSerial()) {
    return;
  }

  Serial.println(F("\n\n*** 检测到新卡片 ***\n"));
  
  // 打印卡片信息
  printUID();
  printCardType();
  
  // 读取目标扇区
  dumpSectors(START_SECTOR, END_SECTOR);
  
  // 停止读取
  mfrc522.PICC_HaltA();
  mfrc522.PCD_StopCrypto1();
  
  Serial.println(F("请移开卡片，然后靠近以再次读取...\n"));
  
  delay(2000);  // 延迟2秒，避免重复读取
}
