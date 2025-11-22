using System;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Text;

namespace PerfectCipherBBS
{
    class Program
    {
        static void Main(string[] args)
        {
            // Wczytanie wiadomości z pliku
            string messagePath = "message.txt";
            if (!File.Exists(messagePath))
            {
                Console.WriteLine($"Brak pliku {messagePath}. Utwórz go obok .exe i wpisz jakąś wiadomość.");
                return;
            }

            string message = File.ReadAllText(messagePath, Encoding.UTF8);
            Console.WriteLine("Oryginalna wiadomość:");
            Console.WriteLine(message);
            Console.WriteLine();

            // Zamiana tekstu na bajty (a pośrednio bity)
            byte[] messageBytes = Encoding.UTF8.GetBytes(message);
            int totalBits = messageBytes.Length * 8;
            Console.WriteLine($"Długość wiadomości: {messageBytes.Length} bajtów ({totalBits} bitów)");
            Console.WriteLine();

            // Generator Blum-Blum-Shub
            BigInteger p = 499;  // l pierw
            BigInteger q = 547;  // l pierw
            BigInteger n = p * q;

            // Ziarno s: dowolne 1 < s < n, względnie pierwsze z n
            BigInteger seed = 159201;

            var bbs = new BlumBlumShub(p, q, seed);

            // Generuje tyle bitów, ile potrzebuje do klucza
            int[] keyBits = bbs.NextBits(totalBits);

            // Testy statystyczne losowości klucza
            Console.WriteLine("=== Testy losowości klucza ===");
            RunMonobitTest(keyBits);
            RunRunsTest(keyBits);
            Console.WriteLine();

            // Zamiana bitów klucza na bajty
            byte[] keyBytes = BitsToBytes(keyBits);
            if (keyBytes.Length != messageBytes.Length)
            {
                Console.WriteLine("Błąd: długość klucza w bajtach różni się od długości wiadomości.");
                return;
            }

            // Szyfrowanie (XOR bajtów tekstu z kluczem)
            byte[] cipherBytes = new byte[messageBytes.Length];
            for (int i = 0; i < messageBytes.Length; i++)
            {
                cipherBytes[i] = (byte)(messageBytes[i] ^ keyBytes[i]);
            }

            string cipherPath = "cipher.bin";
            File.WriteAllBytes(cipherPath, cipherBytes);
            Console.WriteLine($"Szyfrogram zapisany do pliku: {cipherPath}");

            // Odszyfrowanie (ponownie XOR szyfrogramu z tym samym kluczem)
            byte[] decryptedBytes = new byte[cipherBytes.Length];
            for (int i = 0; i < cipherBytes.Length; i++)
            {
                decryptedBytes[i] = (byte)(cipherBytes[i] ^ keyBytes[i]);
            }

            string decryptedMessage = Encoding.UTF8.GetString(decryptedBytes);

            // Sprawdzenie zgodności
            Console.WriteLine();
            Console.WriteLine("Odszyfrowana wiadomość:");
            Console.WriteLine(decryptedMessage);
            Console.WriteLine();

            if (message == decryptedMessage)
            {
                Console.WriteLine("Sukces: odszyfrowana wiadomość jest identyczna z oryginałem.");
            }
            else
            {
                Console.WriteLine("Błąd: odszyfrowana wiadomość różni się od oryginału.");
            }
        }

        // ---- KONWERSJE BIT <-> BAJT ----

        static byte[] BitsToBytes(int[] bits)
        {
            int byteCount = (bits.Length + 7) / 8;
            byte[] result = new byte[byteCount];

            for (int i = 0; i < bits.Length; i++)
            {
                int byteIndex = i / 8;
                int bitIndex = 7 - (i % 8); // zapis "od lewej"
                if (bits[i] == 1)
                {
                    result[byteIndex] |= (byte)(1 << bitIndex);
                }
            }

            return result;
        }

        // ---- TEST 1: MONOBIT (częstości) ----
        // zliczamy ile jest jedynek i zer; sprawdzamy, czy proporcja ~0.5
        static void RunMonobitTest(int[] bits)
        {
            int n = bits.Length;
            int ones = bits.Count(b => b == 1);
            int zeros = n - ones;
            double proportion = (double)ones / n;

            Console.WriteLine("Test monobit (częstości):");
            Console.WriteLine($"  Liczba bitów: {n}");
            Console.WriteLine($"  0: {zeros}, 1: {ones}");
            Console.WriteLine($"  Udział jedynek: {proportion:F4}");

            // Uproszczone kryterium: proporcja w [0.45, 0.55]
            if (proportion >= 0.45 && proportion <= 0.55)
            {
                Console.WriteLine("  Wynik: wygląda git (równomierny rozkład bitów).");
            }
            else
            {
                Console.WriteLine("  Wynik: Uwaga rozkład bitów podejrzanie nierównomierny.");
            }

            Console.WriteLine();
        }

        // ---- TEST 2: RUNS TEST (test serii) - uproszczony ----
        // Sprawdzamy liczbę serii (runs) 0/1 względem wartości oczekiwanej.
        static void RunRunsTest(int[] bits)
        {
            int n = bits.Length;
            int ones = bits.Count(b => b == 1);
            double pi = (double)ones / n; // proporcja jedynek

            Console.WriteLine("Test serii (runs test) - uproszczony:");

            if (Math.Abs(pi - 0.5) >= (2.0 / Math.Sqrt(n)))
            {
                Console.WriteLine("  Ostrzeżenie: proporcja jedynek zbyt daleko od 0.5 - test serii ma mniejszy sens.");
            }

            // Liczymy liczbę serii: przejścia 0->1 i 1->0
            int runs = 1; // pierwsza seria już jest
            for (int i = 1; i < n; i++)
            {
                if (bits[i] != bits[i - 1])
                {
                    runs++;
                }
            }

            double expectedRuns = 2.0 * n * pi * (1.0 - pi);

            Console.WriteLine($"  Liczba serii (runs): {runs}");
            Console.WriteLine($"  Oczekiwana liczba serii (przy losowym ciągu): {expectedRuns:F2}");

            // Bardzo proste kryterium: +/- 20% względem wartości oczekiwanej
            double lower = expectedRuns * 0.8;
            double upper = expectedRuns * 1.2;

            if (runs >= lower && runs <= upper)
            {
                Console.WriteLine("  Wynik: wygląda OK (liczba serii zbliżona do oczekiwanej).");
            }
            else
            {
                Console.WriteLine("  Wynik: OSTRZEŻENIE - liczba serii odbiega od oczekiwanej.");
            }

            Console.WriteLine();
        }
    }

    // ---- IMPLEMENTACJA GENERATORA BLUM-BLUM-SHUB ----

    public class BlumBlumShub
    {
        private readonly BigInteger _n;
        private BigInteger _state;

        public BlumBlumShub(BigInteger p, BigInteger q, BigInteger seed)
        {
            _n = p * q;
            // X0 = s^2 mod n
            _state = BigInteger.Remainder(seed * seed, _n);
        }

        // Jeden bit
        public int NextBit()
        {
            // Xi = Xi-1^2 mod n
            _state = BigInteger.Remainder(_state * _state, _n);
            return (int)(_state % 2);
        }

        // Wiele bitów
        public int[] NextBits(int count)
        {
            int[] bits = new int[count];
            for (int i = 0; i < count; i++)
            {
                bits[i] = NextBit();
            }
            return bits;
        }
    }
}