#ifndef __DELAY_H
#define __DELAY_H
#define u16 unsigned short
#define u32 unsigned int
#define u8 unsigned char
#define BIT(x)	(1 << (x))
	
extern void delay_ms(unsigned short nms);
extern void delay_us(unsigned int nus);
extern void Delay(unsigned int count);
extern void Delay_Init(unsigned char SYSCLK);

extern unsigned short fac_ms;//全局变量
extern unsigned char fac_us;//全局变量


#endif

