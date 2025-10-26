//////////////////////////////////
//端口定义
/////////////////////////////////////////////////////////////////////
//MFRC522
#define SCL_GPIO_CLK   RCC_APB2Periph_GPIOB 
#define SCL_PORT   	   GPIOB
#define SCL_PIN        GPIO_Pin_10

#define SDA_GPIO_CLK   RCC_APB2Periph_GPIOB
#define SDA_PORT  	   GPIOB
#define SDA_PIN        GPIO_Pin_11

#define RST_GPIO_CLK   RCC_APB2Periph_GPIOB
#define RST_PORT  	   GPIOB
#define RST_PIN        GPIO_Pin_2

#define RST_H          GPIO_SetBits(RST_PORT, RST_PIN)
#define RST_L          GPIO_ResetBits(RST_PORT, RST_PIN)

#define SCL_H          GPIO_SetBits(SCL_PORT, SCL_PIN)
#define SCL_L          GPIO_ResetBits(SCL_PORT, SCL_PIN)

#define SDA_H          GPIO_SetBits(SDA_PORT, SDA_PIN)
#define SDA_L          GPIO_ResetBits(SDA_PORT, SDA_PIN)

#define SDA_IN         GPIO_ReadInputDataBit(SDA_PORT, SDA_PIN)

#define TRUE 1
#define FALSE 0


//指示灯
#define LED_PIN                          GPIO_Pin_0  
#define LED_PORT                         GPIOB
#define LED_CLK                          RCC_APB2Periph_GPIOB   

#define LED_ON                           GPIO_SetBits(LED_PORT, LED_PIN)
#define LED_OFF                          GPIO_ResetBits(LED_PORT, LED_PIN)
/////////////////////////////////////////////////////////////////////
//函数原型
/////////////////////////////////////////////////////////////////////
 

#define TRUE 1
#define FALSE 0

