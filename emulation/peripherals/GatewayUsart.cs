using System;
using System.Collections.Generic;
using Antmicro.Renode.Core;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Time;

namespace Antmicro.Renode.Peripherals.UART
{
    // Gateway USART2, 8N1, oversampling by 16. The wire queue is not a receive FIFO.
    public sealed class GatewayUsart : IDoubleWordPeripheral, IUART
    {
        public GatewayUsart(IMachine machine)
        {
            this.machine = machine;
        }

        public void Reset()
        {
            generation++;
            wire.Clear();
            cr1 = cr2 = cr3 = divider = data = 0;
            full = overrun = statusRead = false;
            IRQ.Unset();
        }

        public void WriteChar(byte value)
        {
            if(!Enabled || divider == 0)
            {
                return;
            }
            wire.Enqueue(value);
            if(wire.Count == 1)
            {
                ScheduleFrame();
            }
        }

        private void ScheduleFrame()
        {
            var epoch = generation;
            // Ten bit periods at 16 MHz.
            var duration = TimeInterval.FromNanoseconds(625UL * divider);
            machine.ScheduleAction(duration, _ =>
            {
                if(epoch != generation)
                {
                    return;
                }
                var value = wire.Dequeue();
                if(Enabled)
                {
                    if(full)
                    {
                        overrun = true;
                    }
                    else
                    {
                        data = value;
                        full = true;
                    }
                    UpdateInterrupt();
                }
                if(wire.Count > 0)
                {
                    ScheduleFrame();
                }
            }, name: "Gateway USART2 frame");
        }

        public uint ReadDoubleWord(long offset)
        {
            switch(offset)
            {
                case 0x00:
                    statusRead = true;
                    return 0xC0u | (full ? 0x20u : 0u) | (overrun ? 8u : 0u);
                case 0x04:
                    full = false;
                    if(statusRead)
                    {
                        overrun = false;
                    }
                    statusRead = false;
                    UpdateInterrupt();
                    return data;
                case 0x08: return divider;
                case 0x0C: return cr1;
                case 0x10: return cr2;
                case 0x14: return cr3;
                default: return 0;
            }
        }

        public void WriteDoubleWord(long offset, uint value)
        {
            switch(offset)
            {
                case 0x00:
                    if((value & 0x20) == 0)
                    {
                        full = false;
                    }
                    break;
                case 0x04:
                    if((cr1 & 0x2008) == 0x2008)
                    {
                        CharReceived?.Invoke((byte)value);
                    }
                    break;
                case 0x08: divider = value & 0xFFFF; break;
                case 0x0C: cr1 = value; break;
                case 0x10: cr2 = value; break;
                case 0x14: cr3 = value; break;
            }
            if(!Enabled || divider == 0)
            {
                generation++;
                wire.Clear();
            }
            UpdateInterrupt();
        }

        private void UpdateInterrupt()
        {
            var rxInterrupt = (cr1 & 0x20) != 0;
            IRQ.Set(Enabled && ((full && rxInterrupt) ||
                (overrun && (rxInterrupt || (cr3 & 1) != 0))));
        }

        public GPIO IRQ { get; } = new GPIO();
        public uint BaudRate => divider == 0 ? 0u : 16000000u / divider;
        public Bits StopBits => Bits.One;
        public Parity ParityBit => Parity.None;
        public event Action<byte> CharReceived;

        private bool Enabled => (cr1 & 0x2004) == 0x2004;
        private readonly IMachine machine;
        private readonly Queue<byte> wire = new Queue<byte>();
        private uint cr1, cr2, cr3, divider, data, generation;
        private bool full, overrun, statusRead;
    }
}
