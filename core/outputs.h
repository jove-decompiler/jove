#pragma once
#include "cstd_output.h"

namespace jove {

struct Outputs {
  bool ShouldClose = false;
  FILE *filep = nullptr;

  Outputs() : filep(stderr) {}
  ~Outputs() {
    if (ShouldClose)
      fclose(filep);
  }
  Outputs(const char *path) : ShouldClose(true), filep(fopen(path, "w")) {}

public:
  template <bool MT = true>
  CStdOutput<MT> outs(void) { return CStdOutput<MT>(this->filep); }

  void OutputToFILE(FILE *filep) { this->filep = filep; }
  void OutputToFile(const char *path) {
    this->filep = fopen(path, "w");
    this->ShouldClose = true;
  }
};

static inline CStdOutput<true> StandardError(void) { return CStdOutput(stderr); }

}
