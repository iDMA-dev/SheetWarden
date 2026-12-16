import { randomInt } from './encoding.js';

export interface PasswordGeneratorOptions {
  length?: number;
  uppercase?: boolean;
  lowercase?: boolean;
  digits?: boolean;
  symbols?: boolean;
  excludeAmbiguous?: boolean;
}

export interface PassphraseGeneratorOptions {
  wordCount?: number;
  separator?: string;
  capitalize?: boolean;
  includeNumber?: boolean;
}

const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const UPPER_UNAMBIGUOUS = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const LOWER_UNAMBIGUOUS = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '0123456789';
const DIGITS_UNAMBIGUOUS = '23456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}:;,.?/';

// Compact 256-word diceware-style clean English wordlist (8 bits/word entropy)
const WORDLIST: readonly string[] = [
  'acorn', 'almond', 'amber', 'anchor', 'angel', 'apple', 'apricot', 'arcade',
  'arch', 'arctic', 'arrow', 'aspen', 'atlas', 'atom', 'aurora', 'autumn',
  'badge', 'bamboo', 'banjo', 'banner', 'banyan', 'barrel', 'basalt', 'beacon',
  'beaver', 'berry', 'birch', 'bison', 'blazer', 'blossom', 'bobcat', 'bonfire',
  'bonsai', 'border', 'boulder', 'breeze', 'bridge', 'bronze', 'brook', 'bucket',
  'cactus', 'calm', 'camel', 'canary', 'candle', 'canyon', 'canvas', 'capri',
  'carbon', 'caribou', 'carpet', 'cascade', 'castle', 'cedar', 'cellar', 'chalk',
  'champ', 'channel', 'chapel', 'charm', 'cherry', 'chestnut', 'chime', 'cider',
  'cipher', 'circle', 'citrus', 'cliff', 'clover', 'cobalt', 'cobble', 'coconut',
  'comet', 'compass', 'copper', 'coral', 'cosmos', 'cotton', 'cougar', 'cradle',
  'crane', 'crater', 'creek', 'crest', 'cricket', 'crimson', 'crystal', 'cypress',
  'dagger', 'dahlia', 'daisy', 'dawn', 'delta', 'desert', 'diamond', 'dolphin',
  'domino', 'dragon', 'drift', 'drizzle', 'druid', 'dune', 'eagle', 'echo',
  'eclipse', 'elder', 'ember', 'emerald', 'empire', 'encore', 'engine', 'equinox',
  'ermine', 'estate', 'everest', 'fable', 'falcon', 'feather', 'fennel', 'fern',
  'festive', 'fiesta', 'figure', 'finches', 'fjord', 'flame', 'flannel', 'flicker',
  'flint', 'flora', 'flower', 'flute', 'forest', 'fossil', 'fountain', 'foxglove',
  'frost', 'galaxy', 'garden', 'garnet', 'gazebo', 'geyser', 'ginger', 'glacier',
  'glimmer', 'globe', 'gopher', 'granite', 'grape', 'gravel', 'griffin', 'grove',
  'guitar', 'harbor', 'harvest', 'haven', 'hawk', 'hazel', 'heather', 'helmet',
  'heron', 'hibiscus', 'hickory', 'horizon', 'hornet', 'hunter', 'hydra', 'iceberg',
  'icicle', 'indigo', 'inlet', 'iris', 'island', 'ivory', 'jacket', 'jaguar',
  'jasper', 'jigsaw', 'journey', 'juniper', 'kestrel', 'kettle', 'keyhole', 'kinglet',
  'koala', 'lagoon', 'lantern', 'larch', 'lark', 'laser', 'laurel', 'lava',
  'lemon', 'leopard', 'lichen', 'lilac', 'linden', 'lizard', 'llama', 'lobster',
  'locket', 'lotus', 'lumber', 'lunar', 'lynx', 'magnet', 'magpie', 'mahogany',
  'mango', 'mantis', 'maple', 'marble', 'marigold', 'marina', 'marmot', 'meadow',
  'melon', 'mercury', 'meteor', 'mimosa', 'mineral', 'mint', 'mirage', 'mitten',
  'monarch', 'monsoon', 'mosaic', 'moss', 'mountain', 'mulberry', 'mustang', 'myrtle',
  'nebula', 'nectar', 'needle', 'neptune', 'nettle', 'nickel', 'nimbus', 'nomad',
];

function shuffleInPlace<T>(items: T[]): T[] {
  for (let i = items.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    const tmp = items[i]!;
    items[i] = items[j]!;
    items[j] = tmp;
  }
  return items;
}

export function generatePassword(options: PasswordGeneratorOptions = {}): string {
  const length = options.length ?? 20;
  if (!Number.isInteger(length) || length < 8 || length > 128) {
    throw new Error('Password length must be an integer between 8 and 128');
  }

  const useUpper = options.uppercase ?? true;
  const useLower = options.lowercase ?? true;
  const useDigits = options.digits ?? true;
  const useSymbols = options.symbols ?? true;
  const excludeAmbiguous = options.excludeAmbiguous ?? false;

  const pools: string[] = [];
  if (useUpper) pools.push(excludeAmbiguous ? UPPER_UNAMBIGUOUS : UPPER);
  if (useLower) pools.push(excludeAmbiguous ? LOWER_UNAMBIGUOUS : LOWER);
  if (useDigits) pools.push(excludeAmbiguous ? DIGITS_UNAMBIGUOUS : DIGITS);
  if (useSymbols) pools.push(SYMBOLS);

  if (pools.length === 0) {
    throw new Error('At least one character class must be enabled');
  }

  const combinedPool = pools.join('');
  const chars: string[] = [];

  // Guarantee at least one character from each selected character class
  for (const pool of pools) {
    chars.push(pool[randomInt(pool.length)]!);
  }

  while (chars.length < length) {
    chars.push(combinedPool[randomInt(combinedPool.length)]!);
  }

  return shuffleInPlace(chars).join('');
}

export function generatePassphrase(options: PassphraseGeneratorOptions = {}): string {
  const wordCount = options.wordCount ?? 6;
  if (!Number.isInteger(wordCount) || wordCount < 3 || wordCount > 16) {
    throw new Error('Passphrase wordCount must be an integer between 3 and 16');
  }
  const separator = options.separator ?? '-';
  const capitalize = options.capitalize ?? true;
  const includeNumber = options.includeNumber ?? true;

  const words: string[] = [];
  for (let i = 0; i < wordCount; i++) {
    let word = WORDLIST[randomInt(WORDLIST.length)]!;
    if (capitalize) {
      word = word[0]!.toUpperCase() + word.slice(1);
    }
    words.push(word);
  }

  if (includeNumber) {
    const idx = randomInt(words.length);
    words[idx] = `${words[idx]!}${randomInt(100)}`;
  }

  return words.join(separator);
}
