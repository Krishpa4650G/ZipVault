using System.Buffers.Binary;

namespace ZipVault.Core.Engine;

/// <summary>
/// Zero-dependency Slicing-by-8 IEEE 802.3 CRC-32 incremental calculator.
/// </summary>
public struct Crc32Calculator
{
    private static readonly uint[,] Tables = BuildTables();
    private uint _crc;

    public Crc32Calculator()
    {
        _crc = 0xFFFFFFFFU;
    }

    public void Update(ReadOnlySpan<byte> data)
    {
        uint crc = _crc;
        int i = 0;

        while (i + 8 <= data.Length)
        {
            uint lo = crc ^ BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(i, 4));
            uint hi = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(i + 4, 4));

            crc = Tables[7, lo & 0xFF]
                ^ Tables[6, (lo >> 8) & 0xFF]
                ^ Tables[5, (lo >> 16) & 0xFF]
                ^ Tables[4, lo >> 24]
                ^ Tables[3, hi & 0xFF]
                ^ Tables[2, (hi >> 8) & 0xFF]
                ^ Tables[1, (hi >> 16) & 0xFF]
                ^ Tables[0, hi >> 24];

            i += 8;
        }

        while (i < data.Length)
        {
            crc = (crc >> 8) ^ Tables[0, (crc ^ data[i]) & 0xFF];
            i++;
        }

        _crc = crc;
    }

    public readonly uint FinalizeHash() => ~_crc;

    public static uint Compute(ReadOnlySpan<byte> data)
    {
        var calc = new Crc32Calculator();
        calc.Update(data);
        return calc.FinalizeHash();
    }

    private static uint[,] BuildTables()
    {
        var tables = new uint[8, 256];

        for (uint i = 0; i < 256; i++)
        {
            uint crc = i;
            for (int bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320U : crc >> 1;
            }
            tables[0, i] = crc;
        }

        for (int t = 1; t < 8; t++)
        {
            for (int i = 0; i < 256; i++)
            {
                uint prev = tables[t - 1, i];
                tables[t, i] = (prev >> 8) ^ tables[0, prev & 0xFF];
            }
        }

        return tables;
    }
}
