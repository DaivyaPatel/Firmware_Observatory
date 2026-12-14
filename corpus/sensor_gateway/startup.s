/* STM32F407VG reset and exception entry points.
 * IRQ ordering follows ST's STM32F407xx CMSIS device definition.
 * Application code supplies SystemInit and main.
 */
.syntax unified
.cpu cortex-m4
.thumb

.section .isr_vector, "a", %progbits
.balign 512
.global g_pfnVectors
.type g_pfnVectors, %object
g_pfnVectors:
    .word _estack
    .word Reset_Handler
    .word NMI_Handler
    .word HardFault_Handler
    .word MemManage_Handler
    .word BusFault_Handler
    .word UsageFault_Handler
    .word 0
    .word 0
    .word 0
    .word 0
    .word SVC_Handler
    .word DebugMon_Handler
    .word 0
    .word PendSV_Handler
    .word SysTick_Handler
    .word WWDG_IRQHandler
    .word PVD_IRQHandler
    .word TAMP_STAMP_IRQHandler
    .word RTC_WKUP_IRQHandler
    .word FLASH_IRQHandler
    .word RCC_IRQHandler
    .word EXTI0_IRQHandler
    .word EXTI1_IRQHandler
    .word EXTI2_IRQHandler
    .word EXTI3_IRQHandler
    .word EXTI4_IRQHandler
    .word DMA1_Stream0_IRQHandler
    .word DMA1_Stream1_IRQHandler
    .word DMA1_Stream2_IRQHandler
    .word DMA1_Stream3_IRQHandler
    .word DMA1_Stream4_IRQHandler
    .word DMA1_Stream5_IRQHandler
    .word DMA1_Stream6_IRQHandler
    .word ADC_IRQHandler
    .word CAN1_TX_IRQHandler
    .word CAN1_RX0_IRQHandler
    .word CAN1_RX1_IRQHandler
    .word CAN1_SCE_IRQHandler
    .word EXTI9_5_IRQHandler
    .word TIM1_BRK_TIM9_IRQHandler
    .word TIM1_UP_TIM10_IRQHandler
    .word TIM1_TRG_COM_TIM11_IRQHandler
    .word TIM1_CC_IRQHandler
    .word TIM2_IRQHandler
    .word TIM3_IRQHandler
    .word TIM4_IRQHandler
    .word I2C1_EV_IRQHandler
    .word I2C1_ER_IRQHandler
    .word I2C2_EV_IRQHandler
    .word I2C2_ER_IRQHandler
    .word SPI1_IRQHandler
    .word SPI2_IRQHandler
    .word USART1_IRQHandler
    .word USART2_IRQHandler
    .word USART3_IRQHandler
    .word EXTI15_10_IRQHandler
    .word RTC_Alarm_IRQHandler
    .word OTG_FS_WKUP_IRQHandler
    .word TIM8_BRK_TIM12_IRQHandler
    .word TIM8_UP_TIM13_IRQHandler
    .word TIM8_TRG_COM_TIM14_IRQHandler
    .word TIM8_CC_IRQHandler
    .word DMA1_Stream7_IRQHandler
    .word FSMC_IRQHandler
    .word SDIO_IRQHandler
    .word TIM5_IRQHandler
    .word SPI3_IRQHandler
    .word UART4_IRQHandler
    .word UART5_IRQHandler
    .word TIM6_DAC_IRQHandler
    .word TIM7_IRQHandler
    .word DMA2_Stream0_IRQHandler
    .word DMA2_Stream1_IRQHandler
    .word DMA2_Stream2_IRQHandler
    .word DMA2_Stream3_IRQHandler
    .word DMA2_Stream4_IRQHandler
    .word ETH_IRQHandler
    .word ETH_WKUP_IRQHandler
    .word CAN2_TX_IRQHandler
    .word CAN2_RX0_IRQHandler
    .word CAN2_RX1_IRQHandler
    .word CAN2_SCE_IRQHandler
    .word OTG_FS_IRQHandler
    .word DMA2_Stream5_IRQHandler
    .word DMA2_Stream6_IRQHandler
    .word DMA2_Stream7_IRQHandler
    .word USART6_IRQHandler
    .word I2C3_EV_IRQHandler
    .word I2C3_ER_IRQHandler
    .word OTG_HS_EP1_OUT_IRQHandler
    .word OTG_HS_EP1_IN_IRQHandler
    .word OTG_HS_WKUP_IRQHandler
    .word OTG_HS_IRQHandler
    .word DCMI_IRQHandler
    .word 0
    .word HASH_RNG_IRQHandler
    .word FPU_IRQHandler
.size g_pfnVectors, .-g_pfnVectors

.section .text.Reset_Handler, "ax", %progbits
.global Reset_Handler
.type Reset_Handler, %function
.thumb_func
Reset_Handler:
    ldr sp, =_estack

    /* Use the canonical flash vector table after boot alias remapping. */
    ldr r0, =0xE000ED08
    ldr r1, =g_pfnVectors
    str r1, [r0]
    dsb
    isb

    ldr r0, =_sidata
    ldr r1, =_sdata
    ldr r2, =_edata
.Lcopy:
    cmp r1, r2
    bhs .Lzero_setup
    ldr r3, [r0], #4
    str r3, [r1], #4
    b .Lcopy

.Lzero_setup:
    ldr r1, =_sbss
    ldr r2, =_ebss
    movs r3, #0
.Lzero:
    cmp r1, r2
    bhs .Lcall_main
    str r3, [r1], #4
    b .Lzero

.Lcall_main:
    bl SystemInit
    bl main
    /* A bare-metal main has no caller to return to. */
    b Default_Handler
.size Reset_Handler, .-Reset_Handler
.ltorg

.section .text.Default_Handler, "ax", %progbits
.global Default_Handler
.type Default_Handler, %function
.thumb_func
Default_Handler:
    b Default_Handler
.size Default_Handler, .-Default_Handler

/* Strong application handlers override these Thumb aliases. */
.macro default_handler name
    .weak \name
    .thumb_set \name, Default_Handler
.endm
default_handler NMI_Handler
default_handler HardFault_Handler
default_handler MemManage_Handler
default_handler BusFault_Handler
default_handler UsageFault_Handler
default_handler SVC_Handler
default_handler DebugMon_Handler
default_handler PendSV_Handler
default_handler SysTick_Handler
default_handler WWDG_IRQHandler
default_handler PVD_IRQHandler
default_handler TAMP_STAMP_IRQHandler
default_handler RTC_WKUP_IRQHandler
default_handler FLASH_IRQHandler
default_handler RCC_IRQHandler
default_handler EXTI0_IRQHandler
default_handler EXTI1_IRQHandler
default_handler EXTI2_IRQHandler
default_handler EXTI3_IRQHandler
default_handler EXTI4_IRQHandler
default_handler DMA1_Stream0_IRQHandler
default_handler DMA1_Stream1_IRQHandler
default_handler DMA1_Stream2_IRQHandler
default_handler DMA1_Stream3_IRQHandler
default_handler DMA1_Stream4_IRQHandler
default_handler DMA1_Stream5_IRQHandler
default_handler DMA1_Stream6_IRQHandler
default_handler ADC_IRQHandler
default_handler CAN1_TX_IRQHandler
default_handler CAN1_RX0_IRQHandler
default_handler CAN1_RX1_IRQHandler
default_handler CAN1_SCE_IRQHandler
default_handler EXTI9_5_IRQHandler
default_handler TIM1_BRK_TIM9_IRQHandler
default_handler TIM1_UP_TIM10_IRQHandler
default_handler TIM1_TRG_COM_TIM11_IRQHandler
default_handler TIM1_CC_IRQHandler
default_handler TIM2_IRQHandler
default_handler TIM3_IRQHandler
default_handler TIM4_IRQHandler
default_handler I2C1_EV_IRQHandler
default_handler I2C1_ER_IRQHandler
default_handler I2C2_EV_IRQHandler
default_handler I2C2_ER_IRQHandler
default_handler SPI1_IRQHandler
default_handler SPI2_IRQHandler
default_handler USART1_IRQHandler
default_handler USART2_IRQHandler
default_handler USART3_IRQHandler
default_handler EXTI15_10_IRQHandler
default_handler RTC_Alarm_IRQHandler
default_handler OTG_FS_WKUP_IRQHandler
default_handler TIM8_BRK_TIM12_IRQHandler
default_handler TIM8_UP_TIM13_IRQHandler
default_handler TIM8_TRG_COM_TIM14_IRQHandler
default_handler TIM8_CC_IRQHandler
default_handler DMA1_Stream7_IRQHandler
default_handler FSMC_IRQHandler
default_handler SDIO_IRQHandler
default_handler TIM5_IRQHandler
default_handler SPI3_IRQHandler
default_handler UART4_IRQHandler
default_handler UART5_IRQHandler
default_handler TIM6_DAC_IRQHandler
default_handler TIM7_IRQHandler
default_handler DMA2_Stream0_IRQHandler
default_handler DMA2_Stream1_IRQHandler
default_handler DMA2_Stream2_IRQHandler
default_handler DMA2_Stream3_IRQHandler
default_handler DMA2_Stream4_IRQHandler
default_handler ETH_IRQHandler
default_handler ETH_WKUP_IRQHandler
default_handler CAN2_TX_IRQHandler
default_handler CAN2_RX0_IRQHandler
default_handler CAN2_RX1_IRQHandler
default_handler CAN2_SCE_IRQHandler
default_handler OTG_FS_IRQHandler
default_handler DMA2_Stream5_IRQHandler
default_handler DMA2_Stream6_IRQHandler
default_handler DMA2_Stream7_IRQHandler
default_handler USART6_IRQHandler
default_handler I2C3_EV_IRQHandler
default_handler I2C3_ER_IRQHandler
default_handler OTG_HS_EP1_OUT_IRQHandler
default_handler OTG_HS_EP1_IN_IRQHandler
default_handler OTG_HS_WKUP_IRQHandler
default_handler OTG_HS_IRQHandler
default_handler DCMI_IRQHandler
default_handler HASH_RNG_IRQHandler
default_handler FPU_IRQHandler

.section .note.GNU-stack, "", %progbits
