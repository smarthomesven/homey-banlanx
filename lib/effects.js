/**
 * Effect tables for the BanlanX SPI controllers (SP5xxE / SP6xxE family).
 *
 * Dynamic Color mode (0x03) has 146 numbered effects (1-146).
 *
 * IMPORTANT: these names are the EXACT strings embedded in the BanlanX
 * Android app v3.3.5 (com.spled.scenex) — extracted directly from the Dart
 * AOT snapshot object pool:
 *   List<String>(146) ["Rainbow", "Rainbow Meteor", "Rainbow Comet", ...]
 * (pool entry next to field uy.PYc in library ZDo; the same 146-entry list is
 * used by the /sp630e UI family the SP528E belongs to).
 *
 */

'use strict';

/** Effect number -> name for MODE_DYNAMIC_COLOR (3). 1..146 */
const SPI_DYNAMIC_COLOR_EFFECTS = [
  [1, "Rainbow"],
  [2, "Rainbow Meteor"],
  [3, "Rainbow Comet"],
  [4, "Rainbow Segment"],
  [5, "Rainbow Wave"],
  [6, "Rainbow Jump"],
  [7, "Rainbow Stars"],
  [8, "Rainbow Spin"],
  [9, "Red Yellow Fire"],
  [10, "Red Purple Fire"],
  [11, "Green Yellow Fire"],
  [12, "Green Cyan Fire"],
  [13, "Blue Purple Fire"],
  [14, "Blue Cyan Fire"],
  [15, "Red Comet"],
  [16, "Green Comet"],
  [17, "Blue Comet"],
  [18, "Yellow Comet"],
  [19, "Cyan Comet"],
  [20, "Purple Comet"],
  [21, "White Comet"],
  [22, "Red Meteor"],
  [23, "Green Meteor"],
  [24, "Blue Meteor"],
  [25, "Yellow Meteor"],
  [26, "Cyan Meteor"],
  [27, "Purple Meteor"],
  [28, "White Meteor"],
  [29, "Red Green Gradual Snake"],
  [30, "Red Blue Gradual Snake"],
  [31, "Red Yellow Gradual Snake"],
  [32, "Red Cyan Gradual Snake"],
  [33, "Red Purple Gradual Snake"],
  [34, "Red White Gradual Snake"],
  [35, "Green Blue Gradual Snake"],
  [36, "Green Yellow Gradual Snake"],
  [37, "Green Cyan Gradual Snake"],
  [38, "Green Purple Gradual Snake"],
  [39, "Green White Gradual Snake"],
  [40, "Blue Yellow Gradual Snake"],
  [41, "Blue Cyan Gradual Snake"],
  [42, "Blue Purple Gradual Snake"],
  [43, "Blue White Gradual Snake"],
  [44, "Yellow Cyan Gradual Snake"],
  [45, "Yellow Purple Gradual Snake"],
  [46, "Yellow White Gradual Snake"],
  [47, "Cyan Purple Gradual Snake"],
  [48, "Cyan White Gradual Snake"],
  [49, "Purple White Gradual Snake"],
  [50, "Red Wave"],
  [51, "Green Wave"],
  [52, "Blue Wave"],
  [53, "Yellow Wave"],
  [54, "Cyan Wave"],
  [55, "Purple Wave"],
  [56, "White Wave"],
  [57, "Red Green Wave"],
  [58, "Red Blue Wave"],
  [59, "Red Yellow Wave"],
  [60, "Red Cyan Wave"],
  [61, "Red Purple Wave"],
  [62, "Red White Wave"],
  [63, "Green Blue Wave"],
  [64, "Green Yellow Wave"],
  [65, "Green Cyan Wave"],
  [66, "Green Purple Wave"],
  [67, "Green White Wave"],
  [68, "Blue Yellow Wave"],
  [69, "Blue Cyan Wave"],
  [70, "Blue Purple Wave"],
  [71, "Blue White Wave"],
  [72, "Yellow Cyan Wave"],
  [73, "Yellow Purple Wave"],
  [74, "Yellow White Wave"],
  [75, "Cyan Purple Wave"],
  [76, "Cyan White Wave"],
  [77, "Purple White Wave"],
  [78, "Red Stars"],
  [79, "Green Stars"],
  [80, "Blue Stars"],
  [81, "Yellow Stars"],
  [82, "Cyan Stars"],
  [83, "Purple Stars"],
  [84, "White Stars"],
  [85, "Red Background Stars"],
  [86, "Green Background Stars"],
  [87, "Blue Background Stars"],
  [88, "Yellow Background Stars"],
  [89, "Cyan Background Stars"],
  [90, "Purple Background Stars"],
  [91, "Red White Background Stars"],
  [92, "Green White Background Stars"],
  [93, "Blue White Background Stars"],
  [94, "Yellow White Background Stars"],
  [95, "Cyan White Background Stars"],
  [96, "Purple White Background Stars"],
  [97, "White White Background Stars"],
  [98, "Red Breath"],
  [99, "Green Breath"],
  [100, "Blue Breath"],
  [101, "Yellow Breath"],
  [102, "Cyan Breath"],
  [103, "Purple Breath"],
  [104, "White Breath"],
  [105, "Red Stacking"],
  [106, "Green Stacking"],
  [107, "Blue Stacking"],
  [108, "Yellow Stacking"],
  [109, "Cyan Stacking"],
  [110, "Purple Stacking"],
  [111, "White Stacking"],
  [112, "Full Color Stack"],
  [113, "Red to Green Stack"],
  [114, "Green to Blue Stack"],
  [115, "Blue to Yellow Stack"],
  [116, "Yellow to Cyan Stack"],
  [117, "Cyan to Purple Stack"],
  [118, "Purple to White Stack"],
  [119, "Red Blue White Snake"],
  [120, "Green Yellow White Snake"],
  [121, "Red Green White Snake"],
  [122, "Red Yellow Snake"],
  [123, "Red White Snake"],
  [124, "Green White Snake"],
  [125, "Red Comet Spin"],
  [126, "Green Comet Spin"],
  [127, "Blue Comet Spin"],
  [128, "Yellow Comet Spin"],
  [129, "Cyan Comet Spin"],
  [130, "Purple Comet Spin"],
  [131, "White Comet Spin"],
  [132, "Red Dot Spin"],
  [133, "Green Dot Spin"],
  [134, "Blue Dot Spin"],
  [135, "Yellow Dot Spin"],
  [136, "Cyan Dot Spin"],
  [137, "Purple Dot Spin"],
  [138, "White Dot Spin"],
  [139, "Red Segment Spin"],
  [140, "Green Segment Spin"],
  [141, "Blue Segment Spin"],
  [142, "Yellow Segment Spin"],
  [143, "Cyan Segment Spin"],
  [144, "Purple Segment Spin"],
  [145, "White Segment Spin"],
  [146, "Gradient"],
];

/** Static color mode (1). */
const SPI_STATIC_COLOR_EFFECTS = [
  [1, "Solid Color"],
];

/** Dynamic white mode (4). 1..10 */
const SPI_DYNAMIC_WHITE_EFFECTS = [
  [1, "White Color Flow Forward"],
  [2, "White Color Flow Backward"],
  [3, "White Color Gradient"],
  [4, "White Color Chasing Dots"],
  [5, "White Color Rainbow"],
  [6, "White Color Meteor"],
  [7, "White Color Chasing Dots"],
  [8, "White Color Comet"],
  [9, "White Color Wave"],
  [10, "White Color Stacking"],
];

/** Reverse map: name -> effect number (dynamic color). */
const SPI_DYNAMIC_COLOR_EFFECT_BY_NAME = {};
for (const [num, name] of SPI_DYNAMIC_COLOR_EFFECTS) {
  SPI_DYNAMIC_COLOR_EFFECT_BY_NAME[name] = num;
}

/** Reverse map: name -> effect number (dynamic white). */
const SPI_DYNAMIC_WHITE_EFFECT_BY_NAME = {};
for (const [num, name] of SPI_DYNAMIC_WHITE_EFFECTS) {
  SPI_DYNAMIC_WHITE_EFFECT_BY_NAME[name] = num;
}

module.exports = {
  SPI_DYNAMIC_COLOR_EFFECTS,
  SPI_STATIC_COLOR_EFFECTS,
  SPI_DYNAMIC_WHITE_EFFECTS,
  SPI_DYNAMIC_COLOR_EFFECT_BY_NAME,
  SPI_DYNAMIC_WHITE_EFFECT_BY_NAME,
};
